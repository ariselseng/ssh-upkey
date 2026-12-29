package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ariselseng/ssh-upkey/internal/fsutil"
	"github.com/ariselseng/ssh-upkey/internal/sshconfig"
)

type paths struct {
	home      string
	sshDir    string
	config    string
	upkeyDir  string
	backupDir string
	stateFile string
}

func newPaths(home string) (paths, error) {
	if home == "" || !filepath.IsAbs(home) {
		return paths{}, errors.New("home directory is missing or not absolute")
	}
	sshDir := filepath.Join(home, ".ssh")
	upkeyDir := filepath.Join(sshDir, "upkey")
	return paths{
		home:      home,
		sshDir:    sshDir,
		config:    filepath.Join(sshDir, "config"),
		upkeyDir:  upkeyDir,
		backupDir: filepath.Join(upkeyDir, "backups"),
		stateFile: filepath.Join(upkeyDir, "state.json"),
	}, nil
}

func ensureDir(path string) error {
	if fi, err := os.Stat(path); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

type pendingState struct {
	Backup          string `json:"backup"`
	PrevConfigBlock []byte `json:"prev_config_block,omitempty"`
	OldLine         []byte `json:"old_line,omitempty"`
	NewBlob         []byte `json:"new_blob,omitempty"`
}

type hostState struct {
	LastBackup      string        `json:"last_backup,omitempty"`
	PrevConfigBlock []byte        `json:"prev_config_block,omitempty"`
	OldLine         []byte        `json:"old_line,omitempty"`
	NewBlob         []byte        `json:"new_blob,omitempty"`
	Pending         *pendingState `json:"pending,omitempty"`
}

type stateData struct {
	Hosts map[string]hostState `json:"hosts"`
}

func loadState(p paths) (stateData, error) {
	s := stateData{Hosts: map[string]hostState{}}
	data, err := os.ReadFile(p.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("invalid state file %s: %w", p.stateFile, err)
	}
	if s.Hosts == nil {
		s.Hosts = map[string]hostState{}
	}
	return s, nil
}

func saveState(p paths, s stateData) error {
	if err := ensureDir(p.upkeyDir); err != nil {
		return err
	}
	if s.Hosts == nil {
		s.Hosts = map[string]hostState{}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fsutil.WriteFileAtomic(p.stateFile, data, 0o600)
}

type snapshot struct {
	path     string
	exists   bool
	dangling bool
	data     []byte
}

func takeSnapshot(path string) (snapshot, error) {
	s := snapshot{path: path}
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling symlink is still an existing path we must not delete; it
		// had no target content to back up or restore.
		if lfi, lerr := os.Lstat(path); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			s.dangling = true
			return s, nil
		}
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if !fi.Mode().IsRegular() {
		return s, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	s.exists = true
	s.data = data
	return s, nil
}

func snapshotsEqual(a, b snapshot) bool {
	return a.exists == b.exists && a.dangling == b.dangling && bytes.Equal(a.data, b.data)
}

// verifySnapshotUnchanged refuses to write if path no longer matches the
// snapshot that was read earlier.
func verifySnapshotUnchanged(path string, want snapshot) error {
	cur, err := takeSnapshot(path)
	if err != nil {
		return err
	}
	if !snapshotsEqual(cur, want) {
		return fmt.Errorf("%s changed while preparing the change; refusing to overwrite it", path)
	}
	return nil
}

func restoreSnapshot(s snapshot) error {
	if s.dangling {
		// Remove only the target created through the dangling symlink so the
		// symlink becomes dangling again; the link itself is preserved.
		target, _, _, err := fsutil.ResolveWriteTarget(s.path)
		if err != nil {
			return err
		}
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if !s.exists {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return fsutil.WriteFileAtomic(s.path, s.data, 0o600)
}

// backupConfig stores a byte-exact copy of the current ~/.ssh/config under
// ~/.ssh/upkey/backups before it is patched. Backups are new files with mode
// 0600 and are never deleted by ssh-upkey.
func backupConfig(p paths, data []byte) (string, error) {
	if err := ensureDir(p.upkeyDir); err != nil {
		return "", err
	}
	if err := ensureDir(p.backupDir); err != nil {
		return "", err
	}
	// O_EXCL guarantees that an existing backup is never overwritten, even on
	// the extremely unlikely timestamp/random collision.
	for attempt := 0; attempt < 8; attempt++ {
		name := fmt.Sprintf("config-%s-%s.bak", time.Now().UTC().Format("20060102T150405Z"), randHex(8))
		path := filepath.Join(p.backupDir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, werr := f.Write(data)
		if werr == nil {
			werr = f.Sync()
		}
		cerr := f.Close()
		if werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(path)
			return "", werr
		}
		return path, nil
	}
	return "", errors.New("could not find an available backup name")
}

func configBlockFromSnapshot(s snapshot, host string) ([]byte, error) {
	if !s.exists {
		return nil, nil
	}
	return sshconfig.CurrentBlock(s.data, host)
}

// applyConfigBlock writes the managed Host block directly at the top of
// ~/.ssh/config. Before an existing config is changed, a backup is written.
func applyConfigBlock(p paths, s snapshot, host, identityPath string) error {
	var data []byte
	if s.exists {
		data = s.data
	}
	out, _, err := sshconfig.UpsertBlock(data, host, identityPath)
	if err != nil {
		return err
	}
	if s.exists && bytes.Equal(out, data) {
		return nil
	}
	if err := verifySnapshotUnchanged(p.config, s); err != nil {
		return err
	}
	if s.exists {
		if _, err := backupConfig(p, s.data); err != nil {
			return fmt.Errorf("could not back up ssh-config: %w", err)
		}
	}
	if err := ensureDir(p.sshDir); err != nil {
		return err
	}
	if err := verifySnapshotUnchanged(p.config, s); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p.config, out, 0o600)
}

// setConfigBlock snapshots ~/.ssh/config, returns its previous managed block
// for host (nil if none) and writes the new block at the top.
func setConfigBlock(p paths, host, identityPath string) (cfgSnap snapshot, prevBlock []byte, err error) {
	cfgSnap, err = takeSnapshot(p.config)
	if err != nil {
		return cfgSnap, nil, err
	}
	prevBlock, err = configBlockFromSnapshot(cfgSnap, host)
	if err != nil {
		return cfgSnap, nil, err
	}
	if err := applyConfigBlock(p, cfgSnap, host, identityPath); err != nil {
		return cfgSnap, nil, err
	}
	return cfgSnap, prevBlock, nil
}

// rollbackLocalConfigBlock removes the managed block for host from
// ~/.ssh/config and prepends prev (the block from before the last upgrade, if
// any). The current config is backed up before it is changed.
func rollbackLocalConfigBlock(p paths, host string, prev []byte) error {
	snap, err := takeSnapshot(p.config)
	if err != nil {
		return err
	}
	var data []byte
	if snap.exists {
		data = snap.data
	}
	base, _, err := sshconfig.RemoveBlock(data, host)
	if err != nil {
		return err
	}
	out := sshconfig.PrependBlock(base, prev)
	var orig []byte
	if snap.exists {
		orig = snap.data
	}
	if bytes.Equal(out, orig) {
		return nil
	}
	if !snap.exists && len(out) == 0 {
		return nil
	}
	if err := verifySnapshotUnchanged(p.config, snap); err != nil {
		return err
	}
	if snap.exists {
		if _, err := backupConfig(p, snap.data); err != nil {
			return fmt.Errorf("could not back up ssh-config: %w", err)
		}
	}
	if err := ensureDir(p.sshDir); err != nil {
		return err
	}
	if err := verifySnapshotUnchanged(p.config, snap); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p.config, out, 0o600)
}
