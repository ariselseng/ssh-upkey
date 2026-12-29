//go:build unix

// Package fsutil provides atomic file replacement that follows and preserves
// symbolic links and keeps the target's owner and permissions.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const maxSymlinks = 40

// ResolveWriteTarget follows a chain of symlinks and returns the final path,
// its FileInfo if it exists, and whether it exists. A dangling symlink resolves
// to the (currently missing) target so writing creates the target and keeps
// the link intact.
func ResolveWriteTarget(path string) (target string, info os.FileInfo, exists bool, err error) {
	cur := path
	for i := 0; i <= maxSymlinks; i++ {
		fi, lerr := os.Lstat(cur)
		if errors.Is(lerr, os.ErrNotExist) {
			return cur, nil, false, nil
		}
		if lerr != nil {
			return "", nil, false, lerr
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if !fi.Mode().IsRegular() {
				return "", nil, false, fmt.Errorf("%s is not a regular file", path)
			}
			return cur, fi, true, nil
		}
		if i == maxSymlinks {
			break
		}
		link, rerr := os.Readlink(cur)
		if rerr != nil {
			return "", nil, false, rerr
		}
		if filepath.IsAbs(link) {
			cur = link
		} else {
			cur = filepath.Join(filepath.Dir(cur), link)
		}
	}
	return "", nil, false, fmt.Errorf("too many symbolic links in %s", path)
}

// WriteFileAtomic atomically replaces path with data. It writes to a temporary
// file in the target's directory and renames it into place. If path is a
// symlink, the final target is replaced and the symlink is preserved. If the
// target exists, its owner, group and mode are preserved; otherwise
// defaultMode is used (masked to permission plus setuid/setgid/sticky bits).
func WriteFileAtomic(path string, data []byte, defaultMode os.FileMode) (retErr error) {
	target, info, exists, err := ResolveWriteTarget(path)
	if err != nil {
		return err
	}
	mode := defaultMode & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	var uid, gid int
	if exists {
		mode = info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("could not read owner of %s", path)
		}
		uid, gid = int(st.Uid), int(st.Gid)
	}
	dir := filepath.Dir(target)
	if fi, serr := os.Stat(dir); serr != nil || !fi.IsDir() {
		if serr != nil {
			return serr
		}
		return fmt.Errorf("%s is not a directory", dir)
	}
	tmp, err := os.CreateTemp(dir, ".upkey-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if retErr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if exists {
		if err := tmp.Chown(uid, gid); err != nil {
			return fmt.Errorf("could not preserve owner on %s: %w", path, err)
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("could not preserve permissions on %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	// Best-effort directory fsync for crash durability.
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
