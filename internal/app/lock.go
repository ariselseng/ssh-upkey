//go:build unix

package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// acquireLock takes an exclusive, non-blocking advisory lock so two mutating
// ssh-upkey runs cannot race on ~/.ssh/config or state.json. Dry-run does not
// take the lock because it must not write anything.
func acquireLock(p paths) (func(), error) {
	if err := ensureDir(p.upkeyDir); err != nil {
		return nil, err
	}
	path := filepath.Join(p.upkeyDir, "lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("another ssh-upkey run is in progress (%s)", path)
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
