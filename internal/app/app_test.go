package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
)

func TestBuildRemoteCommandQuoting(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	script := `printf '%s\n' "$1"`
	arg := `x'y $(touch ` + marker + `); "z" ` + "\n" + "`touch " + marker + "`"
	remote := buildRemoteCommand(script, []string{arg})
	cmd := exec.Command("sh", "-c", remote)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sh -c failed: %v: %s", err, out)
	}
	want := arg + "\n"
	if string(out) != want {
		t.Fatalf("quoted arg roundtrip: got %q want %q (command %q)", out, want, remote)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("quoting allowed command injection")
	}
	if got := shellQuote(""); got != "''" {
		t.Fatalf("shellQuote empty=%q", got)
	}
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("shellQuote=%q", got)
	}
}

func TestBackupNameAndControls(t *testing.T) {
	good := "authorized_keys.upkey-20261229T120000Z-abcd1234.bak"
	if !validBackupName(good) {
		t.Fatalf("validBackupName(%q)=false", good)
	}
	for _, bad := range []string{
		"", "authorized_keys.upkey-x.bak/../evil", "authorized_keys.upkey-x.txt",
		"../authorized_keys.upkey-x.bak", "authorized_keys.upkey-..bak", "authorized_keys.upkey-a\\b.bak",
	} {
		if validBackupName(bad) {
			t.Errorf("validBackupName(%q)=true", bad)
		}
	}
	if !hasControl("a\nb") || !hasControl("a\x00b") || !hasControl("a\x7fb") || !hasControl("a\u0085b") {
		t.Fatal("hasControl missed a control character")
	}
	if hasControl("/home/äri/.ssh") {
		t.Fatal("hasControl rejected ordinary UTF-8")
	}
	if err := classifyMasterErr(errors.New("Host key verification failed")); !isSkip(err) {
		t.Fatalf("master host-key failure should be skip, got %v", err)
	}
	if err := classifyMasterErr(errors.New("Connection refused")); isSkip(err) {
		t.Fatalf("connection refused should not be skip")
	}
}

func countBackups(t *testing.T, p paths) []string {
	t.Helper()
	entries, err := os.ReadDir(p.backupDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestLocalConfigBlockBackupAndSnapshots(t *testing.T) {
	home := t.TempDir()
	p, err := newPaths(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orig := "Host foo\n  User bar\n"
	// Existing config is a symlink to a real file with non-default mode.
	realCfg := filepath.Join(p.sshDir, "config.real")
	if err := os.WriteFile(realCfg, []byte(orig), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realCfg, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("config.real", p.config); err != nil {
		t.Fatal(err)
	}
	cfgSnap, prev, err := setConfigBlock(p, "foo", "/home/x/.ssh/upkey/keys/id_ecdsa_p384")
	if err != nil {
		t.Fatal(err)
	}
	if prev != nil {
		t.Fatalf("unexpected previous block %q", prev)
	}
	cfgData, err := os.ReadFile(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(cfgData), "# ssh-upkey:begin ") {
		t.Fatalf("managed block is not at the top of config:\n%s", cfgData)
	}
	if !strings.HasSuffix(string(cfgData), orig) {
		t.Fatalf("original config was not preserved after the block:\n%s", cfgData)
	}
	for _, want := range []string{
		"Host foo\n",
		"IdentityFile /home/x/.ssh/upkey/keys/id_ecdsa_p384\n",
		"IdentitiesOnly yes\n",
		"# ssh-upkey:end ",
	} {
		if !strings.Contains(string(cfgData), want) {
			t.Fatalf("config block missing %q:\n%s", want, cfgData)
		}
	}
	if fi, err := os.Lstat(p.config); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config symlink was replaced: %v %v", fi, err)
	}
	if fi, err := os.Stat(realCfg); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("config mode not preserved: %v %v", fi, err)
	}
	// A byte-exact backup must exist before the patch and stay untouched by
	// an immediate rollback.
	backups := countBackups(t, p)
	if len(backups) != 1 {
		t.Fatalf("expected 1 config backup, got %v", backups)
	}
	if !strings.HasPrefix(backups[0], "config-") || !strings.HasSuffix(backups[0], ".bak") {
		t.Fatalf("unexpected backup name %q", backups[0])
	}
	bakPath := filepath.Join(p.backupDir, backups[0])
	bak, err := os.ReadFile(bakPath)
	if err != nil || string(bak) != orig {
		t.Fatalf("backup content=%q err=%v", bak, err)
	}
	if fi, err := os.Stat(bakPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode=%v err=%v", fi, err)
	}
	if err := restoreSnapshot(cfgSnap); err != nil {
		t.Fatal(err)
	}
	gotCfg, _ := os.ReadFile(p.config)
	if string(gotCfg) != orig {
		t.Fatalf("config restore mismatch: %q", gotCfg)
	}
	if fi, err := os.Stat(realCfg); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode lost after restore: %v %v", fi, err)
	}
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("backup should remain after restore: %v", err)
	}
	if fi, err := os.Lstat(p.config); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config symlink lost after restore")
	}
}

func TestConfigNotPatchedIfBackupFails(t *testing.T) {
	home := t.TempDir()
	p, _ := newPaths(home)
	_ = os.MkdirAll(p.upkeyDir, 0o700)
	orig := "Host foo\n  User bar\n"
	if err := os.WriteFile(p.config, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make the backup path impossible to create as a directory/file.
	if err := os.WriteFile(p.backupDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setConfigBlock(p, "foo", "/keys/new"); err == nil {
		t.Fatal("expected backup failure to abort config patch")
	}
	got, _ := os.ReadFile(p.config)
	if string(got) != orig {
		t.Fatalf("config changed despite backup failure: %q", got)
	}
}

func TestRollbackBlockRestoresPrevious(t *testing.T) {
	home := t.TempDir()
	p, _ := newPaths(home)
	_ = os.MkdirAll(p.sshDir, 0o700)
	userCfg := "Host a\n  HostName a.example\n"
	if err := os.WriteFile(p.config, []byte(userCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setConfigBlock(p, "a", "/keys/one"); err != nil {
		t.Fatal(err)
	}
	oneCfg, _ := os.ReadFile(p.config)
	if !strings.HasPrefix(string(oneCfg), "# ssh-upkey:begin ") || !strings.HasSuffix(string(oneCfg), userCfg) {
		t.Fatalf("first block layout wrong:\n%s", oneCfg)
	}
	// Second upgrade replaces the old block at the top; previous block is the
	// "one" block and user config is untouched.
	_, prev, err := setConfigBlock(p, "a", "/keys/two")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prev), "IdentityFile /keys/one") {
		t.Fatalf("prev block=%q", prev)
	}
	twoCfg, _ := os.ReadFile(p.config)
	if strings.Contains(string(twoCfg), "/keys/one") || !strings.Contains(string(twoCfg), "/keys/two") || !strings.HasSuffix(string(twoCfg), userCfg) {
		t.Fatalf("second block layout wrong:\n%s", twoCfg)
	}
	if got := len(countBackups(t, p)); got != 2 {
		t.Fatalf("expected 2 backups after two patches, got %d", got)
	}
	if err := rollbackLocalConfigBlock(p, "a", prev); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p.config)
	if !strings.HasPrefix(string(data), "# ssh-upkey:begin ") || !strings.Contains(string(data), "/keys/one") ||
		strings.Contains(string(data), "/keys/two") || !strings.HasSuffix(string(data), userCfg) {
		t.Fatalf("rollback block wrong:\n%s", data)
	}
	if got := len(countBackups(t, p)); got != 3 {
		t.Fatalf("expected backup before rollback patch, got %d", got)
	}
	// Rolling back to "no block" removes it and leaves the user's config exact.
	if err := rollbackLocalConfigBlock(p, "a", nil); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(p.config)
	if string(data) != userCfg {
		t.Fatalf("rollback to no block left %q, want %q", data, userCfg)
	}
}

func TestCanceledContext(t *testing.T) {
	// A canceled context must make Run return promptly without network use.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := &App{Ex: RealExecutor{}, Home: t.TempDir(), Out: &strings.Builder{}, Err: &strings.Builder{}}
	if code := a.Run(ctx, Options{Host: "example.invalid"}); code == 0 {
		t.Fatal("expected non-zero exit for canceled context")
	}
}

func TestDanglingConfigSymlinkSnapshot(t *testing.T) {
	home := t.TempDir()
	p, _ := newPaths(home)
	_ = os.MkdirAll(p.sshDir, 0o700)
	if err := os.Symlink("missing-target", p.config); err != nil {
		t.Fatal(err)
	}
	cfgSnap, _, err := setConfigBlock(p, "foo", "/keys/a")
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p.config); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v %v", fi, err)
	}
	target := filepath.Join(p.sshDir, "missing-target")
	if data, err := os.ReadFile(target); err != nil || !strings.Contains(string(data), "IdentityFile /keys/a") {
		t.Fatalf("target not created through symlink: %q %v", data, err)
	}
	if got := len(countBackups(t, p)); got != 0 {
		t.Fatalf("dangling symlink should not create an empty backup, got %d", got)
	}
	if err := restoreSnapshot(cfgSnap); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p.config); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink lost after restore")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target should be removed again to restore dangling symlink, err=%v", err)
	}
}

func TestEnsureKeyLinePresent(t *testing.T) {
	blob := testBlob("ssh-ed25519", 9)
	line := []byte("no-pty " + strings.TrimSpace(string(authkeys.PublicKeyLine("ssh-ed25519", blob))))
	base := []byte("other-key\n")
	got := ensureKeyLinePresent(base, blob, line)
	want := "other-key\n" + string(line) + "\n"
	if string(got) != want {
		t.Fatalf("ensureKeyLinePresent=%q want %q", got, want)
	}
	again := ensureKeyLinePresent(got, blob, line)
	if !bytes.Equal(again, got) {
		t.Fatalf("ensureKeyLinePresent duplicated an existing key: %q", again)
	}
	missingNL := []byte("no-newline")
	got = ensureKeyLinePresent(missingNL, blob, line)
	if string(got) != "no-newline\n"+string(line)+"\n" {
		t.Fatalf("missing newline not handled: %q", got)
	}
}

func TestAdvisoryLockExcludesSecondHolder(t *testing.T) {
	home := t.TempDir()
	p, _ := newPaths(home)
	release, err := acquireLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := acquireLock(p); err == nil {
		second()
		release()
		t.Fatal("second lock acquisition unexpectedly succeeded")
	}
	release()
	release2, err := acquireLock(p)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	release2()
}

func TestRunValidation(t *testing.T) {
	cases := []Options{
		{All: true, Rollback: true, Host: "h"},
		{Rollback: true},
		{All: true, Host: "h"},
		{},
		{Rollback: true, KeepOld: true, Host: "h"},
		{Host: "-bad"},
		{Host: "bad$host"},
	}
	for _, opts := range cases {
		var out, errb strings.Builder
		a := &App{Home: t.TempDir(), Out: &out, Err: &errb}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if code := a.Run(ctx, opts); code != 2 {
			t.Errorf("Run(%+v)=%d want 2 (err=%q)", opts, code, errb.String())
		}
	}
}

func TestApplyConfigBlockRefusesChangedFile(t *testing.T) {
	home := t.TempDir()
	p, _ := newPaths(home)
	if err := os.MkdirAll(p.sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orig := []byte("Host foo\n  User bar\n")
	if err := os.WriteFile(p.config, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := takeSnapshot(p.config)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte(nil), orig...), []byte("# external edit\n")...)
	if err := os.WriteFile(p.config, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	err = applyConfigBlock(p, snap, "foo", "/home/x/.ssh/id_ecdsa")
	if err == nil || !strings.Contains(err.Error(), "changed while preparing") {
		t.Fatalf("applyConfigBlock error=%v", err)
	}
	if got, _ := os.ReadFile(p.config); !bytes.Equal(got, changed) {
		t.Fatalf("changed config was overwritten: %q", got)
	}
}
