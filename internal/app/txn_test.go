package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
	"github.com/ariselseng/ssh-upkey/internal/level"
	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

// --- fake remote host -------------------------------------------------------

type fakeRemote struct {
	home           string
	info           sshutil.ServerInfo
	files          map[string][]byte
	backups        int
	atomicWrites   int
	closed         bool
	writeHook      func(ctx context.Context, path string, data []byte) error
	requireLiveCtx bool
}

func fakeCtxErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("remote call with canceled context: %w", err)
	}
	return nil
}

func (r *fakeRemote) Info() sshutil.ServerInfo { return r.info }
func (r *fakeRemote) Hello(ctx context.Context, nonce string) (string, error) {
	if r.requireLiveCtx {
		if err := fakeCtxErr(ctx); err != nil {
			return "", err
		}
	}
	return r.home, nil
}
func (r *fakeRemote) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if r.requireLiveCtx {
		if err := fakeCtxErr(ctx); err != nil {
			return nil, err
		}
	}
	data, ok := r.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}
func (r *fakeRemote) Backup(ctx context.Context, target, backup string) error {
	if r.requireLiveCtx {
		if err := fakeCtxErr(ctx); err != nil {
			return err
		}
	}
	if _, exists := r.files[backup]; exists {
		return errors.New("backup exists")
	}
	data, ok := r.files[target]
	if !ok {
		return os.ErrNotExist
	}
	r.files[backup] = append([]byte(nil), data...)
	r.backups++
	return nil
}
func (r *fakeRemote) AtomicWrite(ctx context.Context, path string, data []byte) error {
	if r.requireLiveCtx {
		if err := fakeCtxErr(ctx); err != nil {
			return err
		}
	}
	if r.writeHook != nil {
		if err := r.writeHook(ctx, path, data); err != nil {
			return err
		}
	}
	r.atomicWrites++
	r.files[path] = append([]byte(nil), data...)
	return nil
}
func (r *fakeRemote) Close() { r.closed = true }

// --- fake command executor --------------------------------------------------

type fakeExecutor struct {
	keys     []string
	algs     []string
	pka      []string
	agent    []string
	directFn func(args []string) Result
	normalFn func(args []string) Result
}

func okDebug(fp, sig string) Result {
	return Result{Stderr: []byte(fmt.Sprintf(
		"debug1: Server accepts key: /fake/%s %s %s\n"+
			"debug3: sign_and_send_pubkey: signing using %s %s\n"+
			"debug1: Authenticated to h using \"publickey\".\n",
		sig, sig, fp, sig, fp))}
}

func (f *fakeExecutor) Run(ctx context.Context, stdin []byte, name string, args ...string) Result {
	_ = ctx
	_ = stdin
	if name == "ssh-add" && len(args) == 1 && args[0] == "-L" {
		if len(f.agent) == 0 {
			return Result{ExitCode: 1}
		}
		return Result{Stdout: []byte(strings.Join(f.agent, "\n") + "\n")}
	}
	if name == "ssh-keygen" && len(args) > 0 && args[0] == "-y" {
		path := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" {
				path = args[i+1]
			}
		}
		data, err := os.ReadFile(path + ".pub")
		if err != nil {
			return Result{ExitCode: 1, Stderr: []byte(err.Error())}
		}
		return Result{Stdout: data}
	}
	if name == "ssh" && len(args) >= 2 && args[0] == "-Q" {
		var list []string
		switch args[1] {
		case "key":
			list = f.keys
		case "PubkeyAcceptedAlgorithms":
			list = f.algs
		default:
			return Result{ExitCode: 255, Stderr: []byte("unsupported query")}
		}
		return Result{Stdout: []byte(strings.Join(list, "\n") + "\n")}
	}
	if name == "ssh" && len(args) >= 2 && args[0] == "-G" {
		return Result{Stdout: []byte("pubkeyacceptedalgorithms " + strings.Join(f.pka, ",") + "\n")}
	}
	if name == "ssh" && len(args) > 0 && args[0] == "-vvv" {
		isDirect := false
		for i, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") || (a == "-i" && i+1 < len(args)) {
				isDirect = true
				break
			}
		}
		if isDirect {
			if f.directFn == nil {
				return Result{ExitCode: 255, Stderr: []byte("no direct handler")}
			}
			return f.directFn(args)
		}
		if f.normalFn == nil {
			return Result{ExitCode: 255, Stderr: []byte("no normal handler")}
		}
		return f.normalFn(args)
	}
	return Result{ExitCode: 255, Stderr: []byte("unexpected command: " + name + " " + strings.Join(args, " "))}
}

func (f *fakeExecutor) RunInteractive(ctx context.Context, capture bool, name string, args ...string) Result {
	_ = ctx
	_ = capture
	return Result{ExitCode: 1, Stderr: []byte("unexpected interactive command: " + name + " " + strings.Join(args, " "))}
}

func (f *fakeExecutor) Start(ctx context.Context, stdoutPath, stderrPath, name string, args ...string) (Process, error) {
	_ = ctx
	_ = stdoutPath
	_ = stderrPath
	return nil, fmt.Errorf("unexpected Start: %s %s", name, strings.Join(args, " "))
}

func (f *fakeExecutor) StartWithStdin(ctx context.Context, stdin io.Reader, stdoutPath, stderrPath, name string, args ...string) (Process, error) {
	_ = stdin
	return f.Start(ctx, stdoutPath, stderrPath, name, args...)
}

// --- fixture ----------------------------------------------------------------

type txnFixture struct {
	t          *testing.T
	home       string
	p          paths
	remote     *fakeRemote
	ex         *fakeExecutor
	app        *App
	out        strings.Builder
	errb       strings.Builder
	baseConfig string
	authPath   string
	origAuth   []byte
	oldPubLine []byte
	otherLine  []byte
	blobByAlg  map[string][]byte
	pubByAlg   map[string][]byte
	fpByAlg    map[string]string
	pathByAlg  map[string]string
}

func testBlob(keyType string, tag byte) []byte {
	b := make([]byte, 4+len(keyType)+3)
	binary.BigEndian.PutUint32(b, uint32(len(keyType)))
	copy(b[4:], keyType)
	b[4+len(keyType)] = 1
	b[4+len(keyType)+1] = tag
	b[4+len(keyType)+2] = 2
	return b
}

func targetFor(alg string) level.Target {
	for _, t := range level.Targets() {
		if t.SigAlg == alg {
			return t
		}
	}
	panic("unknown target " + alg)
}

// newTxnFixture creates a local home and fake remote with an old Ed25519 key.
// managedAlgs selects which target keys are pre-created and advertised as
// locally supported.
func newTxnFixture(t *testing.T, managedAlgs ...string) *txnFixture {
	t.Helper()
	home := t.TempDir()
	p, err := newPaths(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fx := &txnFixture{
		t: t, home: home, p: p,
		baseConfig: "Host h\n  HostName h.example\n",
		blobByAlg:  map[string][]byte{},
		pubByAlg:   map[string][]byte{},
		fpByAlg:    map[string]string{},
		pathByAlg:  map[string]string{},
	}
	if err := os.WriteFile(p.config, []byte(fx.baseConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	oldBlob := testBlob("ssh-ed25519", 0x01)
	fx.blobByAlg["ssh-ed25519"] = oldBlob
	fx.fpByAlg["ssh-ed25519"] = authkeys.Fingerprint(oldBlob)
	fx.oldPubLine = authkeys.PublicKeyLine("ssh-ed25519", oldBlob)
	otherBlob := testBlob("ssh-ed25519", 0x02)
	fx.otherLine = authkeys.PublicKeyLine("ssh-ed25519", otherBlob)
	fx.origAuth = append(append([]byte(nil), fx.otherLine...), fx.oldPubLine...)

	agent := []string{string(bytes.TrimSpace(fx.oldPubLine))}
	keys := []string{"ssh-ed25519"}
	algs := []string{"ssh-ed25519"}
	pka := []string{"ssh-ed25519"}
	serverAlgs := []string{"ssh-ed25519"}
	for i, alg := range managedAlgs {
		target := targetFor(alg)
		blob := testBlob(target.KeyType, byte(0x10+i))
		pub := authkeys.PublicKeyLine(target.KeyType, blob)
		keyPath := proposedKeyPath(home, "", "ssh-ed25519", target)
		if err := os.WriteFile(keyPath, []byte("fake-private"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath+".pub", pub, 0o644); err != nil {
			t.Fatal(err)
		}
		fx.blobByAlg[alg] = blob
		fx.pubByAlg[alg] = pub
		fx.fpByAlg[alg] = authkeys.Fingerprint(blob)
		fx.pathByAlg[alg] = keyPath
		agent = append(agent, string(bytes.TrimSpace(pub)))
		keys = append(keys, target.KeyType)
		algs = append(algs, target.SigAlg)
		pka = append(pka, target.SigAlg)
		serverAlgs = append(serverAlgs, target.SigAlg)
	}

	remoteHome := "/home/remote"
	fx.authPath = remoteHome + "/.ssh/authorized_keys"
	remote := &fakeRemote{
		home: remoteHome,
		info: sshutil.ServerInfo{
			SigAlgs:     serverAlgs,
			HasSigAlgs:  true,
			Fingerprint: fx.fpByAlg["ssh-ed25519"],
			SigningAlg:  "ssh-ed25519",
		},
		files: map[string][]byte{fx.authPath: append([]byte(nil), fx.origAuth...)},
	}
	fx.remote = remote
	ex := &fakeExecutor{
		keys: keys, algs: algs, pka: pka, agent: agent,
	}
	fx.ex = ex
	fx.ex.directFn = func(args []string) Result {
		alg := ""
		for _, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") {
				alg = strings.TrimPrefix(a, "PubkeyAcceptedAlgorithms=")
			}
		}
		if alg == "" {
			return Result{ExitCode: 255, Stderr: []byte("missing algorithm")}
		}
		fp, ok := fx.fpByAlg[alg]
		if !ok {
			return Result{ExitCode: 255, Stderr: []byte("unknown target " + alg)}
		}
		return okDebug(fp, alg)
	}
	fx.app = &App{
		Ex: ex, Home: home, In: strings.NewReader(""),
		Out: &fx.out, Err: &fx.errb,
		dialRemote: func(ctx context.Context, ex Executor, host string) (remoteSession, error) {
			_ = ctx
			_ = ex
			_ = host
			return remote, nil
		},
	}
	return fx
}

func (fx *txnFixture) setServerAlgs(algs ...string) {
	fx.remote.info.SigAlgs = append([]string{"ssh-ed25519"}, algs...)
	fx.remote.info.HasSigAlgs = true
}

func (fx *txnFixture) setCurrent(alg string) {
	fx.remote.info.Fingerprint = fx.fpByAlg[alg]
	fx.remote.info.SigningAlg = alg
}

func (fx *txnFixture) normalOK(alg string) Result {
	return okDebug(fx.fpByAlg[alg], alg)
}

func (fx *txnFixture) failNormal() Result {
	return Result{ExitCode: 255, Stderr: []byte("simulated normal test failure")}
}

func (fx *txnFixture) failDirect(alg string) {
	fx.ex.directFn = func(args []string) Result {
		for _, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") &&
				strings.TrimPrefix(a, "PubkeyAcceptedAlgorithms=") == alg {
				return Result{ExitCode: 255, Stderr: []byte("simulated direct failure")}
			}
		}
		return fx.directFnDefault(args)
	}
}

// directFnDefault is the original direct handler; set by tests that override.
func (fx *txnFixture) directFnDefault(args []string) Result {
	alg := ""
	for _, a := range args {
		if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") {
			alg = strings.TrimPrefix(a, "PubkeyAcceptedAlgorithms=")
		}
	}
	if fp, ok := fx.fpByAlg[alg]; ok {
		return okDebug(fp, alg)
	}
	return Result{ExitCode: 255, Stderr: []byte("unknown target " + alg)}
}

func (fx *txnFixture) run(opts Options) int {
	opts.Yes = true
	return fx.runPrompt(opts)
}

func (fx *txnFixture) runCtx(ctx context.Context, opts Options) int {
	opts.Yes = true
	return fx.runPromptCtx(ctx, opts)
}

func (fx *txnFixture) runPrompt(opts Options) int {
	return fx.runPromptCtx(context.Background(), opts)
}

func (fx *txnFixture) runPromptCtx(ctx context.Context, opts Options) int {
	fx.out.Reset()
	fx.errb.Reset()
	return fx.app.Run(ctx, opts)
}

func (fx *txnFixture) file(path string) []byte {
	fx.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		fx.t.Fatal(err)
	}
	return data
}

func (fx *txnFixture) assertConfigBase() {
	fx.t.Helper()
	if got := string(fx.file(fx.p.config)); got != fx.baseConfig {
		fx.t.Fatalf("config not restored to base:\n%s", got)
	}
}

// --- tests ------------------------------------------------------------------

func TestUpgradeTxnSuccessAndNoop(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("run code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if got := strings.TrimSpace(fx.out.String()); got != "h: ed25519 -> ecdsa-p384" {
		t.Fatalf("output=%q", got)
	}
	auth := fx.remote.files[fx.authPath]
	if !bytes.Contains(auth, fx.pubByAlg["ecdsa-sha2-nistp384"]) || bytes.Contains(auth, fx.oldPubLine) {
		t.Fatalf("unexpected authorized_keys after upgrade:\n%s", auth)
	}
	if !bytes.Contains(auth, fx.otherLine) {
		t.Fatal("unrelated key line was lost")
	}
	cfg := string(fx.file(fx.p.config))
	for _, want := range []string{
		"# ssh-upkey:begin ",
		"Host h\n",
		"IdentityFile " + fx.pathByAlg["ecdsa-sha2-nistp384"] + "\n",
		"IdentitiesOnly yes\nHost *\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %q:\n%s", want, cfg)
		}
	}
	if !strings.HasSuffix(cfg, fx.baseConfig) {
		t.Fatalf("base config not preserved after managed block:\n%s", cfg)
	}
	if fx.remote.backups != 1 {
		t.Fatalf("remote backups=%d want 1", fx.remote.backups)
	}
	if got := len(countBackups(t, fx.p)); got != 1 {
		t.Fatalf("local config backups=%d want 1", got)
	}
	st, err := loadState(fx.p)
	if err != nil {
		t.Fatal(err)
	}
	hs := st.Hosts["h"]
	if hs.LastBackup == "" || hs.Pending != nil || hs.PrevConfigBlock != nil {
		t.Fatalf("committed state wrong: %+v", hs)
	}
	if _, ok := fx.remote.files["/home/remote/.ssh/"+hs.LastBackup]; !ok {
		t.Fatal("remote backup file missing")
	}

	// Second run with the new key as current and no higher supported target
	// must be a silent no-op without new backups or config changes.
	fx.setCurrent("ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	writes := fx.remote.atomicWrites
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("noop code=%d err=%q", code, fx.errb.String())
	}
	if strings.TrimSpace(fx.out.String()) != "" {
		t.Fatalf("noop printed %q", fx.out.String())
	}
	if fx.remote.atomicWrites != writes || fx.remote.backups != 1 || len(countBackups(t, fx.p)) != 1 {
		t.Fatal("noop mutated files")
	}
}

func TestUpgradeTxnDirectTestFallback(t *testing.T) {
	fx := newTxnFixture(t, "ssh-mldsa44-ed25519", "ecdsa-sha2-nistp384")
	// Highest candidate fails its direct test; P-384 must be tried next.
	fx.ex.directFn = func(args []string) Result {
		for _, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") {
				alg := strings.TrimPrefix(a, "PubkeyAcceptedAlgorithms=")
				if alg == "ssh-mldsa44-ed25519" {
					return Result{ExitCode: 255, Stderr: []byte("simulated direct failure")}
				}
				return okDebug(fx.fpByAlg[alg], alg)
			}
		}
		return Result{ExitCode: 255, Stderr: []byte("no algorithm")}
	}
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("run code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if got := strings.TrimSpace(fx.out.String()); got != "h: ed25519 -> ecdsa-p384" {
		t.Fatalf("output=%q", got)
	}
	auth := fx.remote.files[fx.authPath]
	if !bytes.Contains(auth, fx.pubByAlg["ecdsa-sha2-nistp384"]) {
		t.Fatal("fallback key missing from authorized_keys")
	}
	if bytes.Contains(auth, fx.pubByAlg["ssh-mldsa44-ed25519"]) || bytes.Contains(auth, fx.oldPubLine) {
		t.Fatalf("failed candidate or old key left in authorized_keys:\n%s", auth)
	}
	if strings.Contains(string(fx.file(fx.p.config)), "ssh-mldsa44") {
		t.Fatal("failed candidate left in config")
	}
}

func TestUpgradeTxnDryRunAndUnsupportedKeyAreSilentNoops(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	if code := fx.run(Options{Host: "h", DryRun: true}); code != 0 {
		t.Fatalf("dry-run code=%d", code)
	}
	if !strings.Contains(fx.out.String(), "h: ed25519 -> ecdsa-p384 (dry-run)") {
		t.Fatalf("dry-run output=%q", fx.out.String())
	}
	if fx.remote.atomicWrites != 0 || fx.remote.backups != 0 {
		t.Fatal("dry-run mutated remote")
	}
	fx.assertConfigBase()
	if _, err := os.Stat(fx.p.backupDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created backup dir: %v", err)
	}
	if _, err := os.Stat(fx.p.stateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created state: %v", err)
	}

	// Hardware-backed keys are skipped rather than replaced.
	fx2 := newTxnFixture(t, "ecdsa-sha2-nistp384")
	skBlob := testBlob("sk-ssh-ed25519@openssh.com", 0x33)
	skPub := authkeys.PublicKeyLine("sk-ssh-ed25519@openssh.com", skBlob)
	fx2.ex.agent = []string{string(bytes.TrimSpace(skPub))}
	fx2.remote.info.Fingerprint = authkeys.Fingerprint(skBlob)
	fx2.remote.files[fx2.authPath] = skPub
	if code := fx2.run(Options{Host: "h"}); code != 1 {
		t.Fatalf("unsupported key code=%d want 1", code)
	}
	if !strings.Contains(fx2.out.String(), "skipped") || !strings.Contains(fx2.out.String(), "is not supported") {
		t.Fatalf("unsupported key output=%q err=%q", fx2.out.String(), fx2.errb.String())
	}
	if fx2.remote.atomicWrites != 0 || fx2.remote.backups != 0 {
		t.Fatal("unsupported key mutated remote")
	}
	fx2.assertConfigBase()
}

func TestUpgradeTxnCleanFailureKeepsPreviousRollbackTarget(t *testing.T) {
	fx := newTxnFixture(t, "ssh-mldsa44-ed25519", "ecdsa-sha2-nistp384")
	// First run: server only offers P-384, so it succeeds and becomes the
	// committed rollback target.
	fx.setServerAlgs("ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("first run code=%d err=%q", code, fx.errb.String())
	}
	firstAuth := append([]byte(nil), fx.remote.files[fx.authPath]...)
	firstConfig := fx.file(fx.p.config)

	// Second run: server now offers mldsa44 too, but its direct test fails.
	fx.setCurrent("ecdsa-sha2-nistp384")
	fx.setServerAlgs("ssh-mldsa44-ed25519", "ecdsa-sha2-nistp384")
	fx.failDirect("ssh-mldsa44-ed25519")
	if code := fx.run(Options{Host: "h"}); code != 1 {
		t.Fatalf("second run code=%d want 1", code)
	}
	if !bytes.Equal(firstAuth, fx.remote.files[fx.authPath]) {
		t.Fatal("failed second run changed remote authorized_keys")
	}
	if !bytes.Equal(firstConfig, fx.file(fx.p.config)) {
		t.Fatal("failed second run changed config")
	}
	st, err := loadState(fx.p)
	if err != nil {
		t.Fatal(err)
	}
	if hs := st.Hosts["h"]; hs.Pending != nil || hs.LastBackup == "" {
		t.Fatalf("pending state not cleared after clean failure: %+v", hs)
	}
	// --rollback must still go back to the pre-first-run Ed25519 state.
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("rollback code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatalf("rollback did not restore original authorized_keys:\n%s", fx.remote.files[fx.authPath])
	}
	fx.assertConfigBase()
}

func TestUpgradeTxnFinalFailureWithRemoteRestoreFailureKeepsNewKeyActive(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	normalCalls := 0
	fx.ex.normalFn = func([]string) Result {
		normalCalls++
		if normalCalls == 1 {
			return fx.normalOK("ecdsa-sha2-nistp384")
		}
		return fx.failNormal() // final test after old key removal
	}
	restoreAttempts := 0
	fx.remote.writeHook = func(ctx context.Context, path string, data []byte) error {
		_ = ctx
		_ = path
		if bytes.Equal(data, fx.origAuth) {
			restoreAttempts++
			if restoreAttempts == 1 {
				return errors.New("simulated remote restore failure")
			}
		}
		return nil
	}
	if code := fx.run(Options{Host: "h"}); code != 1 {
		t.Fatalf("run code=%d want 1; out=%q err=%q", code, fx.out.String(), fx.errb.String())
	}
	if !strings.Contains(fx.errb.String(), "still points to the new key") {
		t.Fatalf("error should explain that new key stays active: %q", fx.errb.String())
	}
	// New config must remain, and the server must still contain the new key.
	cfg := string(fx.file(fx.p.config))
	if !strings.Contains(cfg, fx.pathByAlg["ecdsa-sha2-nistp384"]) {
		t.Fatalf("config was reverted despite failed remote restore:\n%s", cfg)
	}
	auth := fx.remote.files[fx.authPath]
	if !bytes.Contains(auth, fx.pubByAlg["ecdsa-sha2-nistp384"]) || bytes.Contains(auth, fx.oldPubLine) {
		t.Fatalf("expected only new key on remote, got:\n%s", auth)
	}
	st, err := loadState(fx.p)
	if err != nil {
		t.Fatal(err)
	}
	if hs := st.Hosts["h"]; hs.LastBackup == "" || hs.Pending != nil {
		t.Fatalf("new active state not committed after keeping new key: %+v", hs)
	}

	// A later rollback uses that committed state and restores the original.
	fx.remote.writeHook = nil
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("rollback code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatal("rollback did not restore original authorized_keys")
	}
	fx.assertConfigBase()
}

func TestUpgradeTxnCancelDuringFinalTestStillCleansUp(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.remote.requireLiveCtx = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	normalCalls := 0
	fx.ex.normalFn = func([]string) Result {
		normalCalls++
		if normalCalls == 1 {
			return fx.normalOK("ecdsa-sha2-nistp384")
		}
		cancel() // simulate Ctrl-C while the final test is running
		return fx.failNormal()
	}
	if code := fx.runCtx(ctx, Options{Host: "h"}); code != 1 {
		t.Fatalf("run code=%d want 1; out=%q err=%q", code, fx.out.String(), fx.errb.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatalf("authorized_keys not restored after cancellation:\n%s", fx.remote.files[fx.authPath])
	}
	fx.assertConfigBase()
	st, err := loadState(fx.p)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := st.Hosts["h"]; exists {
		t.Fatalf("pending state should be discarded after clean cancellation: %+v", st.Hosts["h"])
	}
}

func TestDirectTestFallsBackWhenPKAOptionBreaksHostKeyAlgorithms(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.directFn = func(args []string) Result {
		for _, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") {
				// Simulate an OpenSSH build where this option also replaces
				// the host-key algorithm list.
				return Result{ExitCode: 255, Stderr: []byte(
					"Unable to negotiate with host: no matching host key type found.")}
			}
		}
		// Retry without PubkeyAcceptedAlgorithms: host-key negotiation works
		// and the logged signing algorithm must still match the target.
		return fx.normalOK("ecdsa-sha2-nistp384")
	}
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("run code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if got := strings.TrimSpace(fx.out.String()); got != "h: ed25519 -> ecdsa-p384" {
		t.Fatalf("output=%q", got)
	}
	auth := fx.remote.files[fx.authPath]
	if !bytes.Contains(auth, fx.pubByAlg["ecdsa-sha2-nistp384"]) || bytes.Contains(auth, fx.oldPubLine) {
		t.Fatalf("unexpected authorized_keys:\n%s", auth)
	}
}

func TestDirectTestRejectsWrongSigningAlgorithmWithoutPKAOption(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.directFn = func(args []string) Result {
		for _, a := range args {
			if strings.HasPrefix(a, "PubkeyAcceptedAlgorithms=") {
				return Result{ExitCode: 255, Stderr: []byte("no matching host key type found")}
			}
		}
		// The retry logs a different signature algorithm than the target.
		return okDebug(fx.fpByAlg["ecdsa-sha2-nistp384"], "ecdsa-sha2-nistp256")
	}
	if code := fx.run(Options{Host: "h"}); code != 1 {
		t.Fatalf("run code=%d want 1; out=%q err=%q", code, fx.out.String(), fx.errb.String())
	}
	if !strings.Contains(fx.errb.String(), "instead of ecdsa-sha2-nistp384") {
		t.Fatalf("error does not mention wrong algorithm: %q", fx.errb.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatal("remote authorized_keys changed on failed direct test")
	}
	fx.assertConfigBase()
}

func TestRollbackTxnLocalConfigFailureKeepsNewKeyUsable(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("upgrade code=%d err=%q", code, fx.errb.String())
	}
	upgradedAuth := append([]byte(nil), fx.remote.files[fx.authPath]...)
	upgradedConfig := fx.file(fx.p.config)

	// Make the local config backup step fail during rollback.
	oldBackupDir := fx.p.backupDir + ".old"
	if err := os.Rename(fx.p.backupDir, oldBackupDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.p.backupDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 1 {
		t.Fatalf("rollback code=%d want 1", code)
	}
	if !bytes.Equal(upgradedConfig, fx.file(fx.p.config)) {
		t.Fatal("failed rollback changed local config")
	}
	afterFail := fx.remote.files[fx.authPath]
	if !bytes.Equal(afterFail, upgradedAuth) {
		t.Fatalf("failed rollback must restore pre-rollback authorized_keys, got:\n%s", afterFail)
	}
	if bytes.Contains(afterFail, fx.oldPubLine) {
		t.Fatal("failed rollback left the old key authorized")
	}

	// Fix the directory and retry: exact backup and base config are restored.
	if err := os.Remove(fx.p.backupDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(oldBackupDir, fx.p.backupDir); err != nil {
		t.Fatal(err)
	}
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("retry rollback code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatal("retry rollback did not restore original authorized_keys")
	}
	fx.assertConfigBase()
}

func TestOriginalKeyBaseAndDerivedPath(t *testing.T) {
	home := "/home/user"
	cases := []struct {
		name, curPath, curType, wantBase string
	}{
		{"plain original", "/home/user/.ssh/keys.d/laptop_server", "ssh-rsa", "/home/user/.ssh/keys.d/laptop_server"},
		{"strip level suffix", "/home/user/.ssh/keys.d/laptop_server_ecdsa-p384", "ecdsa-sha2-nistp384", "/home/user/.ssh/keys.d/laptop_server"},
		{"tilde path", "~/.ssh/keys.d/foo_mldsa44-ed25519", "ssh-mldsa44-ed25519", "/home/user/.ssh/keys.d/foo"},
		{"agent only ed25519", "", "ssh-ed25519", "/home/user/.ssh/id_ed25519"},
		{"agent only rsa", "", "ssh-rsa", "/home/user/.ssh/id_rsa"},
		{"legacy upkey dir is not reused", "/home/user/.ssh/upkey/keys/id_ecdsa_p384", "ecdsa-sha2-nistp384", "/home/user/.ssh/id_ecdsa"},
	}
	for _, c := range cases {
		if got := originalKeyBase(home, c.curPath, c.curType); got != c.wantBase {
			t.Errorf("%s: originalKeyBase=%q want %q", c.name, got, c.wantBase)
		}
	}
	target := targetFor("ecdsa-sha2-nistp384")
	if got := derivedKeyPath("/home/user/.ssh/keys.d/laptop_server", target); got != "/home/user/.ssh/keys.d/laptop_server_ecdsa-p384" {
		t.Errorf("derivedKeyPath=%q", got)
	}
	if got := derivedKeyPath("/home/user/.ssh/id_ed25519", targetFor("ssh-mldsa44-ed25519")); got != "/home/user/.ssh/id_ed25519_mldsa44-ed25519" {
		t.Errorf("derivedKeyPath=%q", got)
	}
}

func TestProposedKeyPathUsesDefaultNames(t *testing.T) {
	home := "/home/user"
	cases := []struct {
		name, curPath, curType string
		target                 string
		want                   string
	}{
		{"default id_rsa -> ecdsa", "/home/user/.ssh/id_rsa", "ssh-rsa", "ecdsa-sha2-nistp384", "/home/user/.ssh/id_ecdsa"},
		{"default id_rsa -> mldsa44", "/home/user/.ssh/id_rsa", "ssh-rsa", "ssh-mldsa44-ed25519", "/home/user/.ssh/id_mldsa44_ed25519"},
		{"default id_ed25519 -> rsa", "/home/user/.ssh/id_ed25519", "ssh-ed25519", "rsa-sha2-512", "/home/user/.ssh/id_rsa"},
		{"default in keys.d -> ecdsa", "/home/user/.ssh/keys.d/id_rsa", "ssh-rsa", "ecdsa-sha2-nistp384", "/home/user/.ssh/keys.d/id_ecdsa"},
		{"custom original keeps suffix", "/home/user/.ssh/keys.d/laptop_server", "ssh-rsa", "ecdsa-sha2-nistp384", "/home/user/.ssh/keys.d/laptop_server_ecdsa-p384"},
		{"managed custom strips old suffix", "/home/user/.ssh/keys.d/laptop_server_ecdsa-p384", "ecdsa-sha2-nistp384", "ssh-mldsa44-ed25519", "/home/user/.ssh/keys.d/laptop_server_mldsa44-ed25519"},
		{"managed default -> next default", "/home/user/.ssh/id_ecdsa", "ecdsa-sha2-nistp384", "ssh-mldsa44-ed25519", "/home/user/.ssh/id_mldsa44_ed25519"},
		{"agent-only ed25519 -> ecdsa", "", "ssh-ed25519", "ecdsa-sha2-nistp384", "/home/user/.ssh/id_ecdsa"},
	}
	for _, c := range cases {
		target := targetFor(c.target)
		if got := proposedKeyPath(home, c.curPath, c.curType, target); got != c.want {
			t.Errorf("%s: proposedKeyPath=%q want %q", c.name, got, c.want)
		}
	}
}

func TestEditableKeyPathCanBeChangedBeforeRun(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	// Move the pre-created target key to a custom location and tell the
	// prompt to use that edited path instead of the proposal.
	origTarget := proposedKeyPath(fx.home, "", "ssh-ed25519", targetFor("ecdsa-sha2-nistp384"))
	custom := filepath.Join(fx.home, ".ssh", "keys.d", "my-custom-p384")
	if err := os.MkdirAll(filepath.Dir(custom), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(origTarget, custom); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(origTarget+".pub", custom+".pub"); err != nil {
		t.Fatal(err)
	}
	fx.app.In = strings.NewReader(custom + "\n")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("run code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	cfg := string(fx.file(fx.p.config))
	if !strings.Contains(cfg, "IdentityFile "+custom+"\n") {
		t.Fatalf("config does not use edited key path %q:\n%s", custom, cfg)
	}
	if _, err := os.Stat(origTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proposed path should not have been created when edited: %v", err)
	}
}

func TestRollbackRejectsKeyNotInBackup(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("upgrade code=%d err=%q", code, fx.errb.String())
	}
	// After the managed config block is removed, ordinary ssh would pick the
	// new default id_ecdsa key. That must not count as a successful rollback.
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 1 {
		t.Fatalf("rollback code=%d want 1", code)
	}
	if !strings.Contains(fx.errb.String(), "not in the backup") {
		t.Fatalf("rollback error does not mention key not in backup: %q", fx.errb.String())
	}
	cfg := string(fx.file(fx.p.config))
	if !strings.Contains(cfg, "IdentityFile "+fx.pathByAlg["ecdsa-sha2-nistp384"]) {
		t.Fatalf("failed rollback did not restore the current managed config:\n%s", cfg)
	}
	afterFail := fx.remote.files[fx.authPath]
	if !bytes.Contains(afterFail, fx.pubByAlg["ecdsa-sha2-nistp384"]) || bytes.Contains(afterFail, fx.oldPubLine) {
		t.Fatalf("failed rollback must restore pre-rollback keys without the old key:\n%s", afterFail)
	}
	// Retrying with the old key available locally completes the rollback and
	// leaves no duplicate old key lines.
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("retry rollback code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	auth := fx.remote.files[fx.authPath]
	if bytes.Contains(auth, fx.pubByAlg["ecdsa-sha2-nistp384"]) || bytes.Count(auth, bytes.TrimSpace(fx.oldPubLine)) != 1 {
		t.Fatalf("rollback retry did not produce exactly one old key:\n%s", auth)
	}
	if !bytes.Contains(auth, fx.otherLine) {
		t.Fatal("rollback retry lost an unrelated key")
	}
	fx.assertConfigBase()
}

func TestRollbackPreservesLaterAuthorizedKeysChanges(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("upgrade code=%d err=%q", code, fx.errb.String())
	}
	// Simulate later manual changes: remove the unrelated original key and add
	// a brand-new key after the upgrade.
	laterBlob := testBlob("ssh-ed25519", 0x77)
	laterLine := authkeys.PublicKeyLine("ssh-ed25519", laterBlob)
	newLine := fx.pubByAlg["ecdsa-sha2-nistp384"]
	fx.remote.files[fx.authPath] = append(append([]byte(nil), laterLine...), newLine...)
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("rollback code=%d err=%q out=%q", code, fx.errb.String(), fx.out.String())
	}
	auth := fx.remote.files[fx.authPath]
	if !bytes.Contains(auth, laterLine) {
		t.Fatalf("rollback removed a key added after the upgrade:\n%s", auth)
	}
	if !bytes.Contains(auth, fx.oldPubLine) {
		t.Fatalf("rollback did not restore the old key:\n%s", auth)
	}
	if bytes.Contains(auth, newLine) {
		t.Fatalf("rollback left the new key behind:\n%s", auth)
	}
	if bytes.Contains(auth, fx.otherLine) {
		t.Fatalf("rollback resurrected a key removed after the upgrade:\n%s", auth)
	}
	fx.assertConfigBase()
}

func TestRollbackFinalWriteFailureRestoresPreRollbackState(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("upgrade code=%d err=%q", code, fx.errb.String())
	}
	upgradedAuth := append([]byte(nil), fx.remote.files[fx.authPath]...)
	upgradedConfig := append([]byte(nil), fx.file(fx.p.config)...)
	// Fail only the final rollback write (the file equal to the old backup).
	fx.remote.writeHook = func(ctx context.Context, path string, data []byte) error {
		_ = ctx
		_ = path
		if bytes.Equal(data, fx.origAuth) {
			return errors.New("simulated final rollback write failure")
		}
		return nil
	}
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ssh-ed25519") }
	if code := fx.run(Options{Host: "h", Rollback: true}); code != 1 {
		t.Fatalf("rollback code=%d want 1; out=%q err=%q", code, fx.out.String(), fx.errb.String())
	}
	if !bytes.Equal(upgradedConfig, fx.file(fx.p.config)) {
		t.Fatalf("failed rollback did not restore current config:\n%s", fx.file(fx.p.config))
	}
	afterFail := fx.remote.files[fx.authPath]
	if !bytes.Equal(upgradedAuth, afterFail) || bytes.Contains(afterFail, fx.oldPubLine) {
		t.Fatalf("failed rollback must restore pre-rollback keys without the old key:\n%s", afterFail)
	}
}

func TestPromptKeyPathIsCancelable(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	var errb strings.Builder
	a := &App{In: pr, Err: &errb}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	target := targetFor("ecdsa-sha2-nistp384")
	_, err := a.promptKeyPath(ctx, target, "/tmp/proposed")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("promptKeyPath error=%v want context.Canceled", err)
	}
}

func TestProposedKeyPathAvoidsExistingIncompatibleKeys(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeKey := func(base, keyType string, tag byte) {
		t.Helper()
		p := filepath.Join(sshDir, base)
		if err := os.WriteFile(p, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
		pub := authkeys.PublicKeyLine(keyType, testBlob(keyType, tag))
		if err := os.WriteFile(p+".pub", pub, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p384 := targetFor("ecdsa-sha2-nistp384")
	rsa := targetFor("rsa-sha2-512")
	// id_ecdsa holds a P-256 key, so P-384 must be proposed as id_ecdsa_p384.
	writeKey("id_ecdsa", "ecdsa-sha2-nistp256", 1)
	if got := proposedKeyPath(home, filepath.Join(sshDir, "id_ed25519"), "ssh-ed25519", p384); got != filepath.Join(sshDir, "id_ecdsa_p384") {
		t.Fatalf("P-384 collision proposal=%q", got)
	}
	// If the alternate is occupied by an incompatible key too, number it.
	writeKey("id_ecdsa_p384", "ecdsa-sha2-nistp256", 2)
	if got := proposedKeyPath(home, filepath.Join(sshDir, "id_ed25519"), "ssh-ed25519", p384); got != filepath.Join(sshDir, "id_ecdsa_p384_2") {
		t.Fatalf("P-384 double collision proposal=%q", got)
	}
	// An id_ecdsa that already contains a valid P-384 key is reusable.
	writeKey("id_ecdsa", "ecdsa-sha2-nistp384", 3)
	if got := proposedKeyPath(home, filepath.Join(sshDir, "id_ed25519"), "ssh-ed25519", p384); got != filepath.Join(sshDir, "id_ecdsa") {
		t.Fatalf("valid P-384 reuse proposal=%q", got)
	}
	// An incompatible existing id_rsa makes the RSA level propose id_rsa_4096.
	writeKey("id_rsa", "ssh-ed25519", 4)
	if got := proposedKeyPath(home, filepath.Join(sshDir, "id_ecdsa"), "ecdsa-sha2-nistp384", rsa); got != filepath.Join(sshDir, "id_rsa_4096") {
		t.Fatalf("RSA collision proposal=%q", got)
	}
}

func TestNonPQKexWarning(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.remote.info.KexAlg = "curve25519-sha256"
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("run code=%d err=%q", code, fx.errb.String())
	}
	errOut := fx.errb.String()
	if !strings.Contains(errOut, "not post-quantum") || !strings.Contains(errOut, "curve25519-sha256") || !strings.Contains(errOut, "sshpq") {
		t.Fatalf("missing PQ kex warning: %q", errOut)
	}
	if got := strings.TrimSpace(fx.out.String()); got != "h: ed25519 -> ecdsa-p384" {
		t.Fatalf("warning leaked into stdout: %q", got)
	}

	fx2 := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx2.remote.info.KexAlg = "mlkem768x25519-sha256"
	fx2.ex.normalFn = func([]string) Result { return fx2.normalOK("ecdsa-sha2-nistp384") }
	if code := fx2.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("PQ run code=%d err=%q", code, fx2.errb.String())
	}
	if strings.Contains(fx2.errb.String(), "not post-quantum") {
		t.Fatalf("unexpected warning for PQ kex: %q", fx2.errb.String())
	}
	if !isPostQuantumKex("sntrup761x25519-sha512@openssh.com") || isPostQuantumKex("curve25519-sha256") {
		t.Fatal("isPostQuantumKex classification wrong")
	}
}

func TestChangeConfirmationAcceptAndCancel(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.app.In = strings.NewReader("\nn\n")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.runPrompt(Options{Host: "h"}); code != 0 {
		t.Fatalf("declined run code=%d want 0; err=%q", code, fx.errb.String())
	}
	if !strings.Contains(fx.out.String(), "Cancelled.") {
		t.Fatalf("decline output=%q", fx.out.String())
	}
	for _, want := range []string{"h: ed25519 -> ecdsa-p384", "new key:", "server:", "old key:", "Proceed? [y/N]"} {
		if !strings.Contains(fx.errb.String(), want) {
			t.Fatalf("summary missing %q: %q", want, fx.errb.String())
		}
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatal("declined upgrade changed authorized_keys")
	}
	fx.assertConfigBase()
	if fx.remote.backups != 0 {
		t.Fatal("declined upgrade created a remote backup")
	}

	fx.app.In = strings.NewReader("\ny\n")
	if code := fx.runPrompt(Options{Host: "h"}); code != 0 {
		t.Fatalf("accepted run code=%d err=%q", code, fx.errb.String())
	}
	if got := strings.TrimSpace(fx.out.String()); got != "h: ed25519 -> ecdsa-p384" {
		t.Fatalf("accepted output=%q", got)
	}
	if bytes.Contains(fx.remote.files[fx.authPath], fx.oldPubLine) {
		t.Fatal("accepted upgrade left old key")
	}
}

func TestConfigChangedDuringUpgradeRefused(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	origDirect := fx.ex.directFn
	fx.ex.directFn = func(args []string) Result {
		data := append([]byte(nil), fx.file(fx.p.config)...)
		data = append(data, []byte("# changed externally\n")...)
		if err := os.WriteFile(fx.p.config, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return origDirect(args)
	}
	if code := fx.run(Options{Host: "h"}); code != 1 {
		t.Fatalf("run code=%d want 1; out=%q err=%q", code, fx.out.String(), fx.errb.String())
	}
	if !strings.Contains(fx.errb.String(), "changed while preparing") {
		t.Fatalf("error does not mention changed config: %q", fx.errb.String())
	}
	if !bytes.Equal(fx.origAuth, fx.remote.files[fx.authPath]) {
		t.Fatalf("remote authorized_keys not restored after refused config write:\n%s", fx.remote.files[fx.authPath])
	}
	cfg := string(fx.file(fx.p.config))
	if !strings.Contains(cfg, "# changed externally") || strings.Contains(cfg, "# ssh-upkey:begin") {
		t.Fatalf("local config was overwritten or managed block left behind:\n%s", cfg)
	}
}

func TestRollbackConfirmationCancel(t *testing.T) {
	fx := newTxnFixture(t, "ecdsa-sha2-nistp384")
	fx.ex.normalFn = func([]string) Result { return fx.normalOK("ecdsa-sha2-nistp384") }
	if code := fx.run(Options{Host: "h"}); code != 0 {
		t.Fatalf("upgrade code=%d err=%q", code, fx.errb.String())
	}
	upgradedAuth := append([]byte(nil), fx.remote.files[fx.authPath]...)
	upgradedConfig := append([]byte(nil), fx.file(fx.p.config)...)
	fx.app.In = strings.NewReader("n\n")
	if code := fx.runPrompt(Options{Host: "h", Rollback: true}); code != 0 {
		t.Fatalf("declined rollback code=%d want 0; err=%q", code, fx.errb.String())
	}
	if !strings.Contains(fx.out.String(), "Cancelled.") || !strings.Contains(fx.errb.String(), "restore backup") {
		t.Fatalf("rollback cancel output=%q err=%q", fx.out.String(), fx.errb.String())
	}
	if !bytes.Equal(upgradedAuth, fx.remote.files[fx.authPath]) || !bytes.Equal(upgradedConfig, fx.file(fx.p.config)) {
		t.Fatal("declined rollback changed remote or config")
	}
}
