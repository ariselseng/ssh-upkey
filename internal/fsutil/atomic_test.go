package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteFileAtomicPreservesSymlinkModeOwner(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(target, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	link1 := filepath.Join(dir, "link1")
	link2 := filepath.Join(dir, "link2")
	if err := os.Symlink("real.conf", link1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("link1", link2); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(link2, []byte("new content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link2); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link2 symlink was replaced: %v %v", fi, err)
	}
	if fi, err := os.Lstat(link1); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link1 symlink was replaced: %v %v", fi, err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "new content" {
		t.Fatalf("target=%q err=%v", data, err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode=%o want 640", fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() {
		t.Fatalf("owner changed: %+v", fi.Sys())
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if len(e.Name()) >= 8 && e.Name()[:8] == ".upkey-t" {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestWriteFileAtomicNewAndDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.conf")
	if err := WriteFileAtomic(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("new file mode: %v %v", fi, err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink("created-target", dangling); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(dangling, []byte("through link"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dangling); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("dangling symlink was replaced")
	}
	data, err := os.ReadFile(filepath.Join(dir, "created-target"))
	if err != nil || string(data) != "through link" {
		t.Fatalf("target=%q err=%v", data, err)
	}
}

func TestWriteFileAtomicRefusesDirectoriesAndLoops(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFileAtomic(dir, []byte("x"), 0o600); err == nil {
		t.Fatal("expected error for directory target")
	}
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	_ = os.Symlink("b", a)
	_ = os.Symlink("a", b)
	if err := WriteFileAtomic(a, []byte("x"), 0o600); err == nil {
		t.Fatal("expected error for symlink loop")
	}
}
