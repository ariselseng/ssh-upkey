package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
)

func validBackupName(name string) bool {
	if !strings.HasPrefix(name, "authorized_keys.upkey-") || !strings.HasSuffix(name, ".bak") {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}

type rollbackInfo struct {
	backupName string
	prevBlock  []byte
	oldLine    []byte
	newBlob    []byte
}

// selectRollbackTarget picks the pending attempt when present (latest backup,
// also after a crash) and otherwise the last committed upgrade.
func selectRollbackTarget(st stateData, host string) (rollbackInfo, error) {
	hs, ok := st.Hosts[host]
	if !ok {
		return rollbackInfo{}, errors.New("no backup registered for this host")
	}
	info := rollbackInfo{
		backupName: hs.LastBackup,
		prevBlock:  hs.PrevConfigBlock,
		oldLine:    hs.OldLine,
		newBlob:    hs.NewBlob,
	}
	if hs.Pending != nil {
		info.backupName = hs.Pending.Backup
		info.prevBlock = hs.Pending.PrevConfigBlock
		info.oldLine = hs.Pending.OldLine
		info.newBlob = hs.Pending.NewBlob
	}
	if info.backupName == "" {
		return rollbackInfo{}, errors.New("no backup registered for this host")
	}
	if !validBackupName(info.backupName) {
		return rollbackInfo{}, errors.New("invalid backup name in the state file")
	}
	return info, nil
}

// ensureKeyLinePresent adds line only when blob is not already present. It
// preserves all other lines in data.
func ensureKeyLinePresent(data, blob, line []byte) []byte {
	f := authkeys.Parse(data)
	if len(f.FindBlob(blob)) > 0 {
		return append([]byte(nil), data...)
	}
	f.AppendLine(line)
	return f.Bytes()
}

// computeRollbackData returns currentData with the post-upgrade key line
// swapped back to the previous key line, preserving every other change made to
// authorized_keys since the upgrade.
func computeRollbackData(currentData, oldLine, oldBlob, newBlob []byte, backupHasNew bool) ([]byte, error) {
	f := authkeys.Parse(currentData)
	oldPresent := len(f.FindBlob(oldBlob)) > 0
	if backupHasNew {
		// The "new" key already existed before the upgrade. Rollback only
		// needs to restore the old line; keep the pre-existing new key and all
		// other current lines.
		if oldPresent {
			return f.Bytes(), nil
		}
		f.AppendLine(oldLine)
		return f.Bytes(), nil
	}
	newEntries := f.FindBlob(newBlob)
	switch len(newEntries) {
	case 0:
		if oldPresent {
			return f.Bytes(), nil
		}
		f.AppendLine(oldLine)
		return f.Bytes(), nil
	case 1:
		if oldPresent {
			// A previous partial rollback already staged the old key. Just
			// remove the new key line so no duplicate old key remains.
			idx := newEntries[0].LineIndex
			f.Lines = append(f.Lines[:idx], f.Lines[idx+1:]...)
		} else {
			idx := newEntries[0].LineIndex
			f.Lines[idx].Content = append([]byte(nil), oldLine...)
		}
		return f.Bytes(), nil
	default:
		return nil, fmt.Errorf("the new key appears on %d lines in authorized_keys; cannot roll back safely", len(newEntries))
	}
}

func backupFingerprints(backupData []byte) map[string]bool {
	out := map[string]bool{}
	for _, e := range authkeys.Parse(backupData).ParseEntries() {
		out[authkeys.Fingerprint(e.Blob)] = true
	}
	return out
}

// deriveRollbackMeta reconstructs old/new key metadata for state written by an
// older ssh-upkey version. It only succeeds when the difference is
// unambiguous; otherwise it refuses rather than overwriting the whole file.
func deriveRollbackMeta(backupData, currentData []byte) (oldLine, newBlob []byte, err error) {
	bf := authkeys.Parse(backupData)
	cf := authkeys.Parse(currentData)
	bEntries := bf.ParseEntries()
	cEntries := cf.ParseEntries()
	curBlobs := map[string]bool{}
	for _, e := range cEntries {
		curBlobs[string(e.Blob)] = true
	}
	backupBlobs := map[string]bool{}
	for _, e := range bEntries {
		backupBlobs[string(e.Blob)] = true
	}
	var missingOld []authkeys.Entry
	for _, e := range bEntries {
		if !curBlobs[string(e.Blob)] {
			missingOld = append(missingOld, e)
		}
	}
	var extraNew []authkeys.Entry
	for _, e := range cEntries {
		if !backupBlobs[string(e.Blob)] {
			extraNew = append(extraNew, e)
		}
	}
	if len(missingOld) == 1 && len(extraNew) <= 1 {
		oldLine = append([]byte(nil), bf.Lines[missingOld[0].LineIndex].Content...)
		if len(extraNew) == 1 {
			newBlob = append([]byte(nil), extraNew[0].Blob...)
		}
		return oldLine, newBlob, nil
	}
	return nil, nil, errors.New("state lacks rollback key metadata and the backup/current difference is ambiguous; refusing to overwrite authorized_keys")
}

// rollbackTxn restores one host's previous authorized_keys line and config
// block while preserving unrelated authorized_keys changes.
type rollbackTxn struct {
	a              *App
	ctx            context.Context
	p              paths
	host           string
	st             stateData
	remote         remoteSession
	authorizedPath string
	backupName     string
	backupData     []byte
	prevBlock      []byte
	oldLine        []byte
	newBlob        []byte
	cfgSnap        snapshot
}

func (a *App) rollbackHost(ctx context.Context, p paths, host string, opts Options) error {
	st, err := loadState(p)
	if err != nil {
		return err
	}
	info, err := selectRollbackTarget(st, host)
	if err != nil {
		return err
	}
	remote, err := a.openRemote(ctx, host)
	if err != nil {
		return classifyMasterErr(err)
	}
	defer remote.Close()

	remoteHome, err := remote.Hello(ctx, randHex(16))
	if err != nil {
		return skipf("%s", err.Error())
	}
	authorizedPath := remoteHome + "/.ssh/authorized_keys"
	backupData, err := remote.ReadFile(ctx, remoteHome+"/.ssh/"+info.backupName)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("backup file does not exist on the server")
	}
	if err != nil {
		return fmt.Errorf("could not read backup: %w", err)
	}
	if opts.DryRun {
		a.out("%s: would restore backup %s (%d bytes) (dry-run)",
			sanitize(host), sanitize(info.backupName), len(backupData))
		return nil
	}
	if !opts.Yes {
		fmt.Fprintf(a.Err, "%s: restore backup %s\n  server: %s\n  config: %s\n",
			sanitize(host), sanitize(info.backupName),
			sanitize(authorizedPath), sanitize(p.config))
		ok, cerr := a.askConfirm(ctx)
		if cerr != nil {
			return cerr
		}
		if !ok {
			a.out("Cancelled.")
			return nil
		}
	}
	t := &rollbackTxn{
		a: a, ctx: ctx, p: p, host: host, st: st,
		remote: remote, authorizedPath: authorizedPath,
		backupName: info.backupName, backupData: backupData,
		prevBlock: info.prevBlock, oldLine: info.oldLine, newBlob: info.newBlob,
	}
	return t.run()
}

func (t *rollbackTxn) run() error {
	backupFPs := backupFingerprints(t.backupData)
	if len(backupFPs) == 0 {
		return errors.New("backup contains no keys; refusing rollback")
	}
	currentData, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if errors.Is(err, os.ErrNotExist) {
		currentData = nil
	} else if err != nil {
		return fmt.Errorf("could not read current authorized_keys: %w", err)
	}
	if len(t.oldLine) == 0 || len(t.newBlob) == 0 {
		oldLine, newBlob, derr := deriveRollbackMeta(t.backupData, currentData)
		if derr != nil {
			return derr
		}
		if len(t.oldLine) == 0 {
			t.oldLine = oldLine
		}
		if len(t.newBlob) == 0 {
			t.newBlob = newBlob
		}
	}
	oldEntry, ok := authkeys.ParseLine(t.oldLine)
	if !ok {
		return errors.New("rollback metadata contains an invalid old authorized_keys line")
	}
	backupHasNew := len(authkeys.Parse(t.backupData).FindBlob(t.newBlob)) > 0
	finalData, err := computeRollbackData(currentData, t.oldLine, oldEntry.Blob, t.newBlob, backupHasNew)
	if err != nil {
		return err
	}
	// Stage current+old so the active config always matches a key present on
	// the server during the transition.
	stagedData := ensureKeyLinePresent(currentData, oldEntry.Blob, t.oldLine)

	if err := t.writeAndVerify(t.ctx, stagedData, !bytes.Equal(stagedData, currentData)); err != nil {
		if rerr := t.restorePreRollbackKeys(currentData); rerr != nil {
			return fmt.Errorf("could not stage both keys (%v); restoring pre-rollback authorized_keys failed (the old key may still be authorized): %v", err, rerr)
		}
		return fmt.Errorf("could not stage both keys in authorized_keys (%w); restored pre-rollback authorized_keys", err)
	}
	if err := t.switchLocalConfig(); err != nil {
		// Config was not changed; remove the temporarily staged old key again.
		if rerr := t.restorePreRollbackKeys(currentData); rerr != nil {
			return fmt.Errorf("%v; restoring pre-rollback authorized_keys failed (the old key may still be authorized): %v", err, rerr)
		}
		return fmt.Errorf("%v; restored pre-rollback authorized_keys", err)
	}
	if err := t.writeAndVerify(t.ctx, finalData, true); err != nil {
		if rerr := t.restoreBeforeRollback(currentData, stagedData); rerr != nil {
			return fmt.Errorf("writing rollback authorized_keys failed (%v); recovery failed: %v", err, rerr)
		}
		return fmt.Errorf("writing rollback authorized_keys failed (%w); restored current config and pre-rollback authorized_keys", err)
	}
	if err := t.verifyFinal(backupFPs, currentData, stagedData); err != nil {
		return err
	}
	return t.commitStateAndReport()
}

func (t *rollbackTxn) writeAndVerify(ctx context.Context, data []byte, write bool) error {
	if write {
		if err := t.remote.AtomicWrite(ctx, t.authorizedPath, data); err != nil {
			return err
		}
	}
	back, err := t.remote.ReadFile(ctx, t.authorizedPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(back, data) {
		return errors.New("authorized_keys does not match after writing")
	}
	return nil
}

// switchLocalConfig rolls back ~/.ssh/config. The post-write test in
// verifyFinal checks that ordinary ssh actually authenticates with a key that
// exists in the backup.
func (t *rollbackTxn) switchLocalConfig() error {
	snap, err := takeSnapshot(t.p.config)
	if err != nil {
		return err
	}
	t.cfgSnap = snap
	if err := rollbackLocalConfigBlock(t.p, t.host, t.prevBlock); err != nil {
		return fmt.Errorf("could not roll back local config (%v); current config still active", err)
	}
	return nil
}

func rollbackTestReason(res normalTestResult, backupFPs map[string]bool) string {
	if !res.OK {
		return res.Detail
	}
	return "regular ssh used key " + sanitize(res.Fingerprint) + " which is not in the backup"
}

// restorePreRollbackKeys removes any temporarily staged old key by restoring
// the authorized_keys content exactly as it was before rollback started.
func (t *rollbackTxn) restorePreRollbackKeys(beforeData []byte) error {
	rctx, cancel := cleanupContext(t.ctx)
	defer cancel()
	return t.writeAndVerify(rctx, beforeData, true)
}

// restoreBeforeRollback restores the current managed config and the
// pre-rollback authorized_keys without leaving the temporarily reintroduced old
// key authorized. It first makes sure both keys are staged so the config switch
// always has a matching key even if the failed write already removed the new
// key. Only after the current config is restored does it write the exact
// pre-rollback file, removing the old key again.
func (t *rollbackTxn) restoreBeforeRollback(beforeData, stagedData []byte) error {
	rctx, cancel := cleanupContext(t.ctx)
	defer cancel()
	if err := t.writeAndVerify(rctx, stagedData, true); err != nil {
		return fmt.Errorf("staging old+new keys for recovery failed (the old key may still be authorized): %w", err)
	}
	if err := restoreSnapshot(t.cfgSnap); err != nil {
		return fmt.Errorf("restoring current config failed (%v); old and new keys remain staged (the old key may still be authorized)", err)
	}
	if err := t.writeAndVerify(rctx, beforeData, true); err != nil {
		return fmt.Errorf("current config restored, but removing the temporary old key failed (the old key may still be authorized): %w", err)
	}
	return nil
}

// verifyFinal tests again after the exact rollback target has been written. On
// failure it restores the current (new) config and the pre-rollback
// authorized_keys, so the old key is not left authorized.
func (t *rollbackTxn) verifyFinal(backupFPs map[string]bool, beforeData, stagedData []byte) error {
	res := t.a.normalTest(t.ctx, t.host)
	if res.OK && backupFPs[res.Fingerprint] {
		return nil
	}
	reason := rollbackTestReason(res, backupFPs)
	if err := t.restoreBeforeRollback(beforeData, stagedData); err != nil {
		return fmt.Errorf("final rollback test failed (%s); %v", reason, err)
	}
	return fmt.Errorf("final rollback test failed (%s); restored current config and pre-rollback authorized_keys", reason)
}

func (t *rollbackTxn) commitStateAndReport() error {
	t.st.Hosts[t.host] = hostState{
		LastBackup:      t.backupName,
		PrevConfigBlock: append([]byte(nil), t.prevBlock...),
		OldLine:         append([]byte(nil), t.oldLine...),
		NewBlob:         append([]byte(nil), t.newBlob...),
	}
	if err := saveState(t.p, t.st); err != nil {
		t.a.errOut("%s: warning: could not update state: %s", sanitize(t.host), sanitize(err.Error()))
	}
	t.a.out("%s: restored backup %s", sanitize(t.host), sanitize(t.backupName))
	return nil
}
