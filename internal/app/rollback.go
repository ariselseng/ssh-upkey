package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// mergeAuthorized returns a file containing both inputs so that a rollback can
// safely switch local config while either the old or the new key still works.
func mergeAuthorized(first, second []byte) []byte {
	if len(first) == 0 {
		return append([]byte(nil), second...)
	}
	out := append([]byte(nil), first...)
	if len(second) == 0 {
		return out
	}
	if out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, second...)
	return out
}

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

// rollbackTarget picks the pending attempt when present (latest backup, also
// after a crash) and otherwise the last committed upgrade.
func rollbackTarget(st stateData, host string) (backupName string, prevBlock []byte, err error) {
	hs, ok := st.Hosts[host]
	if !ok {
		return "", nil, errors.New("no backup registered for this host")
	}
	backupName = hs.LastBackup
	prevBlock = hs.PrevConfigBlock
	if hs.Pending != nil {
		backupName = hs.Pending.Backup
		prevBlock = hs.Pending.PrevConfigBlock
	}
	if backupName == "" {
		return "", nil, errors.New("no backup registered for this host")
	}
	if !validBackupName(backupName) {
		return "", nil, errors.New("invalid backup name in the state file")
	}
	return backupName, prevBlock, nil
}

// rollbackTxn restores one host's previous authorized_keys and config block.
// Remote changes are staged so both keys work until the local config has been
// switched and the old key has been verified.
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
	cfgSnap        snapshot
}

func (a *App) rollbackHost(ctx context.Context, p paths, host string, opts Options) error {
	st, err := loadState(p)
	if err != nil {
		return err
	}
	backupName, prevBlock, err := rollbackTarget(st, host)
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
	backupData, err := remote.ReadFile(ctx, remoteHome+"/.ssh/"+backupName)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("backup file does not exist on the server")
	}
	if err != nil {
		return fmt.Errorf("could not read backup: %w", err)
	}
	if opts.DryRun {
		a.out("%s: would restore backup %s (%d bytes) (dry-run)",
			sanitize(host), sanitize(backupName), len(backupData))
		return nil
	}
	t := &rollbackTxn{
		a: a, ctx: ctx, p: p, host: host, st: st,
		remote: remote, authorizedPath: authorizedPath,
		backupName: backupName, backupData: backupData, prevBlock: prevBlock,
	}
	return t.run()
}

func (t *rollbackTxn) run() error {
	if err := t.stageBothKeys(); err != nil {
		return err
	}
	if err := t.switchLocalConfig(); err != nil {
		return err
	}
	if err := t.writeExactBackup(); err != nil {
		return err
	}
	return t.commitStateAndReport()
}

// stageBothKeys writes current+backup keys remotely. If any later local step
// fails, the currently active key is therefore still present on the server.
func (t *rollbackTxn) stageBothKeys() error {
	current, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if errors.Is(err, os.ErrNotExist) {
		current = nil
	} else if err != nil {
		return fmt.Errorf("could not read current authorized_keys: %w", err)
	}
	merged := mergeAuthorized(t.backupData, current)
	if bytes.Equal(merged, current) {
		return nil
	}
	if err := t.remote.AtomicWrite(t.ctx, t.authorizedPath, merged); err != nil {
		return fmt.Errorf("could not stage both keys in authorized_keys: %w", err)
	}
	back, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if err != nil || !bytes.Equal(back, merged) {
		return errors.New("authorized_keys did not match after staging")
	}
	return nil
}

// switchLocalConfig patches ~/.ssh/config (backing it up first) and checks
// that ordinary ssh works with the previous key. On failure the old config is
// restored; both keys are still staged on the server.
func (t *rollbackTxn) switchLocalConfig() error {
	snap, err := takeSnapshot(t.p.config)
	if err != nil {
		return err
	}
	t.cfgSnap = snap
	if err := rollbackLocalConfigBlock(t.p, t.host, t.prevBlock); err != nil {
		return fmt.Errorf("could not roll back local config (%v); both keys are temporarily in authorized_keys, so the current key still works", err)
	}
	if res := t.a.normalTest(t.ctx, t.host); !res.OK {
		if rerr := restoreSnapshot(t.cfgSnap); rerr != nil {
			return fmt.Errorf("test after config rollback failed (%s); local restore also failed (%v)", res.Detail, rerr)
		}
		return fmt.Errorf("test after config rollback failed (%s); config restored and both keys remain in authorized_keys", res.Detail)
	}
	return nil
}

// writeExactBackup removes any extra keys again and verifies the exact backup.
// If it fails, the previous config and old key still work from the staged union.
func (t *rollbackTxn) writeExactBackup() error {
	if err := t.remote.AtomicWrite(t.ctx, t.authorizedPath, t.backupData); err != nil {
		return fmt.Errorf("config was rolled back and the old key works, but authorized_keys could not be written back exactly: %w", err)
	}
	back, err := t.remote.ReadFile(t.ctx, t.authorizedPath)
	if err != nil || !bytes.Equal(back, t.backupData) {
		return errors.New("config was rolled back and the old key works, but authorized_keys does not exactly match the backup")
	}
	return nil
}

func (t *rollbackTxn) commitStateAndReport() error {
	t.st.Hosts[t.host] = hostState{
		LastBackup:      t.backupName,
		PrevConfigBlock: append([]byte(nil), t.prevBlock...),
	}
	if err := saveState(t.p, t.st); err != nil {
		t.a.errOut("%s: warning: could not update state: %s", sanitize(t.host), sanitize(err.Error()))
	}
	t.a.out("%s: restored backup %s", sanitize(t.host), sanitize(t.backupName))
	return nil
}
