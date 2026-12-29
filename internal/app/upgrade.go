package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
	"github.com/ariselseng/ssh-upkey/internal/level"
	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

// cleanupContext returns a fresh timeout context detached from parent
// cancellation. Rollback and cleanup must still run after Ctrl-C.
func cleanupContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
}

type selectedKey struct {
	target      level.Target
	key         keyInfo
	content     []byte // authorized_keys content with the new key added
	newWasThere bool   // new key already existed with the same options
}

// upgradeTxn holds all state for one host upgrade. Methods map to the numbered
// steps in the README, keeping the transaction logic out of a single huge
// function.
type upgradeTxn struct {
	a    *App
	ctx  context.Context
	p    paths
	host string
	opts Options

	// Connection and remote state (steps 1-2).
	remote         remoteSession
	view           sshutil.ConfigView
	remoteHome     string
	authorizedPath string
	origData       []byte

	// Current key and selected candidates.
	origFile   *authkeys.File
	oldEntry   authkeys.Entry
	oldLine    []byte
	newBlob    []byte
	cur        keyInfo
	curType    string
	curDisplay string
	keyBase    string
	candidates []level.Target

	// Local config and persisted state.
	cfgSnap         snapshot
	prevBlock       []byte
	cfgTouched      bool
	st              stateData
	oldHostState    hostState
	hadOldHostState bool
	pendingSaved    bool
	committed       bool

	// Remote authorized_keys backup (step 4).
	backupName  string
	backupReady bool

	lastDetail string
}

// processHost runs the complete upgrade transaction for one host.
func (a *App) processHost(ctx context.Context, p paths, host string, opts Options) error {
	t := &upgradeTxn{a: a, ctx: ctx, p: p, host: host, opts: opts}
	if err := t.open(); err != nil {
		return err
	}
	defer t.remote.Close()

	if err := t.loadRemote(); err != nil {
		return err
	}
	if err := t.analyzeCurrentKey(); err != nil {
		return err
	}
	a.warnNonPQKex(host, t.remote.Info())
	if opts.DryRun {
		a.printDryRun(host, t.curDisplay, t.candidates, t.remote.Info())
		return nil
	}
	if len(t.candidates) == 0 {
		// Equal or better: do nothing and print nothing.
		return nil
	}
	return t.execute()
}

// Step 1 (connection setup): read the effective local config and open our own
// ControlMaster with the currently working key.
func (t *upgradeTxn) open() error {
	view, err := sshConfigView(t.ctx, t.a.Ex, t.host)
	if err != nil {
		return err
	}
	t.view = view
	remote, err := t.a.openRemote(t.ctx, t.host)
	if err != nil {
		return classifyMasterErr(err)
	}
	t.remote = remote
	return nil
}

// Step 2 (remote inspection): verify a usable shell, discover the remote home
// and read the current authorized_keys.
func (t *upgradeTxn) loadRemote() error {
	home, err := t.remote.Hello(t.ctx, randHex(16))
	if err != nil {
		return skipf("%s", err.Error())
	}
	t.remoteHome = home
	t.authorizedPath = home + "/.ssh/authorized_keys"
	orig, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if errors.Is(err, os.ErrNotExist) {
		return skipf("found no ~/.ssh/authorized_keys (no regular shell or a different AuthorizedKeysFile?)")
	}
	if err != nil {
		return err
	}
	t.origData = orig
	return nil
}

// Steps 2-3 (capabilities and level choice): identify the accepted key and
// collect the target levels better than it that both sides support.
func (t *upgradeTxn) analyzeCurrentKey() error {
	cur, err := resolveCurrentKey(t.ctx, t.a.Ex, t.a.Home, t.view, t.remote.Info())
	if err != nil {
		return skipf("%s", err.Error())
	}
	curType, err := authkeys.KeyTypeFromBlob(cur.blob)
	if err != nil {
		return skipf("invalid key blob for the current key")
	}
	if isCertificateType(curType) {
		return skipf("the current key is a certificate; not supported")
	}
	if !level.SupportedCurrentKeyType(curType) {
		return skipf("current key type %s is not supported; skipping to avoid downgrading", sanitize(curType))
	}
	curBits, err := authkeys.KeyBits(cur.blob)
	if err != nil {
		return err
	}
	curSig := t.remote.Info().SigningAlg
	curRank := level.Rank(curType, curBits, curSig)
	t.cur = cur
	t.curType = curType
	t.curDisplay = level.DisplayName(curType, curBits, curSig)
	t.keyBase = originalKeyBase(t.a.Home, cur.path, curType)

	for _, target := range t.a.supportedTargets(t.view, t.remote.Info()) {
		if target.Rank > curRank {
			t.candidates = append(t.candidates, target)
		}
	}
	return nil
}

// execute performs the mutating part of the upgrade. If it returns an error
// before the host is committed, the deferred cleanup restores the previous
// committed state entry (a pending attempt is never left as the rollback
// target after a clean failure).
func (t *upgradeTxn) execute() error {
	if err := t.findOldAuthorizedLine(); err != nil {
		return err
	}
	if err := t.loadLocalState(); err != nil {
		return err
	}
	defer t.discardPendingIfUncommitted()

	sel, err := t.selectKey()
	if err != nil {
		return err
	}
	t.newBlob = append([]byte(nil), sel.key.blob...)
	// Persist rollback key metadata while the backup is still pending, so a
	// crash after config or authorized_keys changes can still swap exactly
	// this old/new key pair.
	if hs, ok := t.st.Hosts[t.host]; ok && hs.Pending != nil {
		hs.Pending.OldLine = append([]byte(nil), t.oldLine...)
		hs.Pending.NewBlob = append([]byte(nil), t.newBlob...)
		t.st.Hosts[t.host] = hs
		if err := saveState(t.p, t.st); err != nil {
			if rb := t.rollbackAll(); rb != nil {
				return fmt.Errorf("could not save state: %v; rollback failed: %v", err, rb)
			}
			return fmt.Errorf("could not save state: %w", err)
		}
	}
	if err := t.patchConfigAndVerify(sel); err != nil {
		return err
	}
	if !t.opts.KeepOld {
		if err := t.removeOldKeyAndVerify(sel); err != nil {
			return err
		}
	}
	return t.finishSuccess(sel)
}

// Step 4 (prepare): locate the exact old key line and validate local state
// before any server mutation happens.
func (t *upgradeTxn) findOldAuthorizedLine() error {
	t.origFile = authkeys.Parse(t.origData)
	entries := t.origFile.FindBlob(t.cur.blob)
	switch len(entries) {
	case 0:
		return skipf("the current key is not present in ~/.ssh/authorized_keys (AuthorizedKeysFile/Command?)")
	case 1:
		t.oldEntry = entries[0]
		t.oldLine = append([]byte(nil), t.origFile.Lines[t.oldEntry.LineIndex].Content...)
		return nil
	default:
		return fmt.Errorf("the current key blob appears on %d lines in authorized_keys; cannot choose options safely", len(entries))
	}
}

func (t *upgradeTxn) loadLocalState() error {
	snap, err := takeSnapshot(t.p.config)
	if err != nil {
		return err
	}
	t.cfgSnap = snap
	prev, err := configBlockFromSnapshot(snap, t.host)
	if err != nil {
		return err
	}
	t.prevBlock = prev
	st, err := loadState(t.p)
	if err != nil {
		return err
	}
	t.st = st
	t.oldHostState, t.hadOldHostState = st.Hosts[t.host]
	return nil
}

// discardPendingIfUncommitted keeps the previous successful rollback target
// when a run fails cleanly or is aborted before the host is committed.
func (t *upgradeTxn) discardPendingIfUncommitted() {
	if !t.pendingSaved || t.committed {
		return
	}
	if t.hadOldHostState {
		t.st.Hosts[t.host] = t.oldHostState
	} else {
		delete(t.st.Hosts, t.host)
	}
	_ = saveState(t.p, t.st)
}

// Restore helpers use a fresh timeout context and the ControlMaster lifeline,
// so Ctrl-C cannot prevent cleanup.
func (t *upgradeTxn) restoreRemoteData(data []byte) error {
	rctx, cancel := cleanupContext(t.ctx)
	defer cancel()
	if err := t.remote.AtomicWrite(rctx, t.authorizedPath, data); err != nil {
		return err
	}
	back, err := t.remote.ReadFile(rctx, t.authorizedPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(back, data) {
		return errors.New("authorized_keys does not match after restore")
	}
	return nil
}

func (t *upgradeTxn) restoreRemoteOrig() error {
	return t.restoreRemoteData(t.origData)
}

// rollbackAll is safe only while the old key is still on the server (before
// the removal step): restoring the old local config cannot strand the user
// even if the remote restore fails.
func (t *upgradeTxn) rollbackAll() error {
	var errs []string
	if t.cfgTouched {
		if err := restoreSnapshot(t.cfgSnap); err != nil {
			errs = append(errs, "local config: "+sanitize(err.Error()))
		}
	}
	if err := t.restoreRemoteOrig(); err != nil {
		errs = append(errs, "remote authorized_keys: "+sanitize(err.Error()))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ensureBackup takes and verifies the remote authorized_keys backup. It is
// recorded as pending so the previous committed rollback target stays intact
// until this upgrade succeeds.
func (t *upgradeTxn) ensureBackup(newBlob []byte) error {
	if t.backupReady {
		if hs, ok := t.st.Hosts[t.host]; ok && hs.Pending != nil {
			hs.Pending.OldLine = append([]byte(nil), t.oldLine...)
			hs.Pending.NewBlob = append([]byte(nil), newBlob...)
			t.st.Hosts[t.host] = hs
		}
		return nil
	}
	t.backupName = fmt.Sprintf("authorized_keys.upkey-%s-%s.bak",
		time.Now().UTC().Format("20060102T150405Z"), randHex(4))
	backupPath := t.remoteHome + "/.ssh/" + t.backupName
	if err := t.remote.Backup(t.ctx, t.authorizedPath, backupPath); err != nil {
		return err
	}
	back, err := t.remote.ReadFile(t.ctx, backupPath)
	if err != nil {
		return fmt.Errorf("could not read back backup: %w", err)
	}
	if !bytes.Equal(back, t.origData) {
		return errors.New("authorized_keys changed while preparing the upgrade; refusing to modify it")
	}
	hs := t.st.Hosts[t.host]
	hs.Pending = &pendingState{
		Backup:          t.backupName,
		PrevConfigBlock: append([]byte(nil), t.prevBlock...),
		OldLine:         append([]byte(nil), t.oldLine...),
		NewBlob:         append([]byte(nil), newBlob...),
	}
	t.st.Hosts[t.host] = hs
	if err := saveState(t.p, t.st); err != nil {
		return fmt.Errorf("could not save state: %w", err)
	}
	t.backupReady = true
	t.pendingSaved = true
	return nil
}

func (t *upgradeTxn) commitPending() error {
	hs := t.st.Hosts[t.host]
	if hs.Pending != nil {
		hs.LastBackup = hs.Pending.Backup
		hs.PrevConfigBlock = append([]byte(nil), hs.Pending.PrevConfigBlock...)
		hs.OldLine = append([]byte(nil), hs.Pending.OldLine...)
		hs.NewBlob = append([]byte(nil), hs.Pending.NewBlob...)
		hs.Pending = nil
		t.st.Hosts[t.host] = hs
	} else if t.backupName != "" && hs.LastBackup == "" {
		hs.LastBackup = t.backupName
		hs.PrevConfigBlock = append([]byte(nil), t.prevBlock...)
		hs.OldLine = append([]byte(nil), t.oldLine...)
		hs.NewBlob = append([]byte(nil), t.newBlob...)
		t.st.Hosts[t.host] = hs
	}
	return saveState(t.p, t.st)
}

// selectKey tries the candidate levels from best to worst until one passes the
// direct test. Candidate-level failures fall through to the next level; only
// local/infrastructure failures abort immediately.
func (t *upgradeTxn) selectKey() (*selectedKey, error) {
	for _, target := range t.candidates {
		sel, err := t.tryCandidate(target)
		if err != nil {
			return nil, err
		}
		if sel != nil {
			return sel, nil
		}
	}
	if t.backupReady {
		if err := t.restoreRemoteOrig(); err != nil {
			return nil, fmt.Errorf("all levels failed (%s); restore failed: %v", t.lastDetail, err)
		}
	}
	if t.lastDetail == "" {
		t.lastDetail = "no working key"
	}
	return nil, fmt.Errorf("no level worked: %s", t.lastDetail)
}

// tryCandidate returns (nil, nil) when this level is not usable and the next
// one should be tried, and a non-nil error for fatal problems.
func (t *upgradeTxn) tryCandidate(target level.Target) (*selectedKey, error) {
	proposed := proposedKeyPath(t.a.Home, t.cur.path, t.curType, target)
	keyPath, perr := t.a.promptKeyPath(t.ctx, target, proposed)
	if perr != nil {
		return nil, perr
	}
	oldAction := "removed from authorized_keys"
	if t.opts.KeepOld {
		oldAction = "kept (--keep-old)"
	}
	fmt.Fprintf(t.a.Err, "%s: %s -> %s\n  new key: %s\n  server: %s\n  old key: %s\n",
		sanitize(t.host), sanitize(t.curDisplay), sanitize(target.Display),
		sanitize(keyPath), sanitize(t.authorizedPath), oldAction)
	if !t.opts.All && !t.opts.Yes {
		ok, cerr := t.a.askConfirm(t.ctx)
		if cerr != nil {
			return nil, cerr
		}
		if !ok {
			t.a.out("Cancelled.")
			return nil, errCancelled
		}
	}
	ki, err := ensureManagedKey(t.ctx, t.a.Ex, keyPath, target)
	if err != nil {
		if t.backupReady {
			if rb := t.rollbackAll(); rb != nil {
				return nil, fmt.Errorf("%v; rollback failed: %v", err, rb)
			}
		}
		return nil, err
	}
	if bytes.Equal(ki.blob, t.cur.blob) {
		// Removing the "old" line would remove the new key too. This guards
		// against RSA 4096 where the log lacked a reliable signature algorithm.
		t.lastDetail = "candidate key is identical to the current key"
		return nil, nil
	}
	if err := t.ensureBackup(ki.blob); err != nil {
		return nil, err
	}

	candData, newWasThere, err := t.authorizedWithNewKey(ki)
	if err != nil {
		return nil, err
	}
	if !newWasThere {
		if err := t.addNewAuthorizedKey(candData); err != nil {
			return nil, err
		}
	}

	ok, detail := t.a.directTest(t.ctx, t.host, ki, target)
	if !ok {
		t.lastDetail = detail
		if !newWasThere {
			if rb := t.restoreRemoteOrig(); rb != nil {
				return nil, fmt.Errorf("direct test failed (%s); could not remove new key: %v", detail, rb)
			}
		}
		return nil, nil
	}
	return &selectedKey{target: target, key: ki, content: candData, newWasThere: newWasThere}, nil
}

// authorizedWithNewKey returns the original authorized_keys with the new key
// appended using the old line's raw options and comment. If the new blob
// already exists it is reused only when its options are identical.
func (t *upgradeTxn) authorizedWithNewKey(ki keyInfo) ([]byte, bool, error) {
	candFile := t.origFile.Clone()
	existing := candFile.FindBlob(ki.blob)
	switch len(existing) {
	case 0:
		line := authkeys.ReplacementLine(t.oldEntry, ki.keyType, ki.blob)
		candFile.AppendLine(line)
		return candFile.Bytes(), false, nil
	case 1:
		if !bytes.Equal(existing[0].OptionsRaw, t.oldEntry.OptionsRaw) {
			rbErr := t.restoreRemoteOrig()
			if rbErr != nil {
				return nil, false, fmt.Errorf("new key already exists with different options; restore failed: %v", rbErr)
			}
			return nil, false, errors.New("new key already exists in authorized_keys with different options")
		}
		return candFile.Bytes(), true, nil
	default:
		rbErr := t.restoreRemoteOrig()
		if rbErr != nil {
			return nil, false, fmt.Errorf("new key exists on multiple lines; restore failed: %v", rbErr)
		}
		return nil, false, errors.New("new key exists on multiple lines in authorized_keys")
	}
}

// addNewAuthorizedKey writes and verifies the file with the new key added,
// rolling back to the original bytes on failure.
func (t *upgradeTxn) addNewAuthorizedKey(candData []byte) error {
	if err := t.remote.AtomicWrite(t.ctx, t.authorizedPath, candData); err != nil {
		if rb := t.restoreRemoteOrig(); rb != nil {
			return fmt.Errorf("could not add new key: %v; restore failed: %v", err, rb)
		}
		return fmt.Errorf("could not add new key: %w", err)
	}
	back, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if err != nil || !bytes.Equal(back, candData) {
		if rb := t.restoreRemoteOrig(); rb != nil {
			return fmt.Errorf("authorized_keys did not match after writing; restore failed: %v", rb)
		}
		return errors.New("authorized_keys did not match after writing; restored")
	}
	return nil
}

// Step 6: back up and patch ~/.ssh/config, then verify with ordinary ssh that
// the new key and target signature algorithm are really used.
func (t *upgradeTxn) patchConfigAndVerify(sel *selectedKey) error {
	if err := verifySnapshotUnchanged(t.p.config, t.cfgSnap); err != nil {
		if rb := t.rollbackAll(); rb != nil {
			return fmt.Errorf("%v; rollback failed: %v", err, rb)
		}
		return fmt.Errorf("%w; remote changes rolled back", err)
	}
	var err error
	t.cfgSnap, t.prevBlock, err = setConfigBlock(t.p, t.host, sel.key.path)
	if err != nil {
		if rb := t.rollbackAll(); rb != nil {
			return fmt.Errorf("could not update ssh-config: %v; rollback failed: %v", err, rb)
		}
		return fmt.Errorf("could not update ssh-config: %w", err)
	}
	t.cfgTouched = true
	// Keep the pending rollback target in sync with the snapshot that
	// setConfigBlock actually replaced.
	if hs, ok := t.st.Hosts[t.host]; ok && hs.Pending != nil {
		hs.Pending.PrevConfigBlock = append([]byte(nil), t.prevBlock...)
		t.st.Hosts[t.host] = hs
	}
	if ok, detail := t.checkNormal(sel); !ok {
		if rb := t.rollbackAll(); rb != nil {
			return fmt.Errorf("test with regular ssh failed (%s); rollback failed: %v", detail, rb)
		}
		return fmt.Errorf("test with regular ssh failed (%s); rolled back", detail)
	}
	return nil
}

func (t *upgradeTxn) checkNormal(sel *selectedKey) (bool, string) {
	res := t.a.normalTest(t.ctx, t.host)
	if !res.OK {
		return false, res.Detail
	}
	if res.Fingerprint != sel.key.fp {
		return false, "regular ssh used a different key"
	}
	if res.SigningAlg != sel.target.SigAlg {
		return false, fmt.Sprintf("regular ssh used signature %s instead of %s",
			sanitize(res.SigningAlg), sel.target.SigAlg)
	}
	return true, ""
}

// Step 7: remove exactly the old key line and verify again.
func (t *upgradeTxn) removeOldKeyAndVerify(sel *selectedKey) error {
	finalFile := authkeys.Parse(sel.content)
	if err := finalFile.RemoveLine(t.oldEntry.LineIndex); err != nil {
		if rb := t.rollbackAll(); rb != nil {
			return fmt.Errorf("%v; rollback failed: %v", err, rb)
		}
		return err
	}
	finalData := finalFile.Bytes()
	if err := t.remote.AtomicWrite(t.ctx, t.authorizedPath, finalData); err != nil {
		return t.recoverAfterOldRemoval(fmt.Sprintf("could not remove old key: %v", err), sel.content)
	}
	back, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if err != nil || !bytes.Equal(back, finalData) {
		return t.recoverAfterOldRemoval("authorized_keys did not match after removal", sel.content)
	}
	if ok, detail := t.checkNormal(sel); !ok {
		return t.recoverAfterOldRemoval(fmt.Sprintf("test after removing the old key failed (%s)", detail), sel.content)
	}
	return nil
}

// recoverAfterOldRemoval is used once the step that removes the old key has
// started. It never leaves local config pointing at a key absent from the
// server: if remote restore fails, the new key/config stay active and the
// pending backup is committed so --rollback can restore it later.
func (t *upgradeTxn) recoverAfterOldRemoval(reason string, bothContent []byte) error {
	remErr := t.restoreRemoteOrig()
	if remErr == nil {
		if locErr := restoreSnapshot(t.cfgSnap); locErr == nil {
			return fmt.Errorf("%s; backup restored", reason)
		} else {
			// Local config still points to the new key while the server was
			// restored to the old state: put old+new back so new config works.
			if bothErr := t.restoreRemoteData(bothContent); bothErr != nil {
				return fmt.Errorf("%s; local restore failed (%v) and could not restore both keys (%v)", reason, locErr, bothErr)
			}
			if err := t.commitPending(); err != nil {
				t.a.errOut("%s: warning: could not save state: %s", sanitize(t.host), sanitize(err.Error()))
			}
			t.committed = true
			return fmt.Errorf("%s; local restore failed (%v), but both keys are on the server and the new key is active", reason, locErr)
		}
	}
	if err := t.commitPending(); err != nil {
		t.a.errOut("%s: warning: could not save state: %s", sanitize(t.host), sanitize(err.Error()))
	}
	t.committed = true
	return fmt.Errorf("%s; remote restore failed (%v). Local config still points to the new key; use --rollback when the connection works", reason, remErr)
}

// Step 8: print the single success line.
func (t *upgradeTxn) finishSuccess(sel *selectedKey) error {
	t.committed = true
	if err := t.commitPending(); err != nil {
		t.a.errOut("%s: warning: could not update state: %s", sanitize(t.host), sanitize(err.Error()))
	}
	t.a.out("%s: %s -> %s", sanitize(t.host), sanitize(t.curDisplay), sanitize(sel.target.Display))
	return nil
}
