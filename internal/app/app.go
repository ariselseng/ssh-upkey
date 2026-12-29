// Package app implements ssh-upkey's orchestration: capability detection,
// the per-host upgrade transaction, backup/rollback and local configuration.
package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
	"github.com/ariselseng/ssh-upkey/internal/level"
	"github.com/ariselseng/ssh-upkey/internal/sshconfig"
	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

// Options are the command-line flags.
type Options struct {
	All      bool
	DryRun   bool
	KeepOld  bool
	Rollback bool
	Yes      bool
	Host     string
}

var errCancelled = errors.New("cancelled")

// App holds dependencies for one invocation.
type App struct {
	Ex   Executor
	Home string
	In   io.Reader
	Out  io.Writer
	Err  io.Writer

	localLoaded bool
	localKeys   map[string]bool
	localAlgs   map[string]bool

	// dialRemote is an optional test seam for injecting a fake remote host.
	// Production code leaves it nil and uses a real ControlMaster.
	dialRemote func(ctx context.Context, ex Executor, host string) (remoteSession, error)
}

func sanitize(s string) string { return sshutil.Sanitize(s) }

type skipError struct{ msg string }

func (e *skipError) Error() string { return e.msg }
func skipf(format string, args ...any) error {
	return &skipError{msg: fmt.Sprintf(format, args...)}
}
func isSkip(err error) bool {
	var s *skipError
	return errors.As(err, &s)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is practically impossible; fall back to time.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (a *App) out(format string, args ...any) { fmt.Fprintf(a.Out, format+"\n", args...) }
func (a *App) errOut(format string, args ...any) {
	fmt.Fprintf(a.Err, format+"\n", args...)
}

func (a *App) loadLocalCapabilities(ctx context.Context) error {
	if a.localLoaded {
		return nil
	}
	r1 := a.Ex.Run(ctx, nil, sshBinary, "-Q", "key")
	r2 := a.Ex.Run(ctx, nil, sshBinary, "-Q", "PubkeyAcceptedAlgorithms")
	if !r1.OK() {
		msg := "ssh -Q key failed"
		if r1.Err != nil {
			msg = r1.Err.Error()
		} else if len(r1.Stderr) > 0 {
			msg = firstLineSanitized(r1.Stderr)
		}
		return errors.New(msg)
	}
	a.localKeys = map[string]bool{}
	for _, k := range sshutil.ParseList(r1.Stdout) {
		a.localKeys[k] = true
	}
	a.localAlgs = map[string]bool{}
	if r2.OK() {
		for _, k := range sshutil.ParseList(r2.Stdout) {
			a.localAlgs[k] = true
		}
	} else {
		// OpenSSH < 8.5 does not support -Q PubkeyAcceptedAlgorithms. Fall
		// back to the long-standing signature query; targetSupported still
		// requires the key type from -Q key and an effective ssh -G policy.
		r3 := a.Ex.Run(ctx, nil, sshBinary, "-Q", "sig")
		if !r3.OK() {
			msg := "ssh -Q PubkeyAcceptedAlgorithms failed"
			if r2.Err != nil {
				msg = r2.Err.Error()
			} else if len(r2.Stderr) > 0 {
				msg = msg + ": " + firstLineSanitized(r2.Stderr)
			}
			return errors.New(msg)
		}
		for _, k := range sshutil.ParseList(r3.Stdout) {
			a.localAlgs[k] = true
		}
	}
	a.localLoaded = true
	return nil
}

// Run is the CLI entry point after flag parsing. It returns the process exit
// code.
func (a *App) Run(ctx context.Context, opts Options) int {
	p, err := newPaths(a.Home)
	if err != nil {
		a.errOut("ssh-upkey: %s", sanitize(err.Error()))
		return 2
	}
	if opts.All && opts.Rollback {
		a.errOut("ssh-upkey: --all and --rollback cannot be combined")
		return 2
	}
	if opts.Rollback && opts.Host == "" {
		a.errOut("ssh-upkey: --rollback requires a host")
		return 2
	}
	if opts.Rollback && opts.KeepOld {
		a.errOut("ssh-upkey: --rollback and --keep-old cannot be combined")
		return 2
	}
	if opts.All && opts.Host != "" {
		a.errOut("ssh-upkey: --all cannot be combined with a host")
		return 2
	}
	if !opts.All && opts.Host == "" {
		a.errOut("ssh-upkey: missing <host> or --all")
		return 2
	}
	if opts.Host != "" {
		if err := sshconfig.ValidateHost(opts.Host); err != nil {
			a.errOut("ssh-upkey: invalid host: %s", sanitize(err.Error()))
			return 2
		}
	}

	if opts.All {
		hosts, err := sshconfig.ListConcreteHosts(a.Home)
		if err != nil {
			a.errOut("ssh-upkey: could not read ssh-config: %s", sanitize(err.Error()))
			return 1
		}
		if len(hosts) == 0 {
			a.out("No concrete hosts found in ~/.ssh/config.")
			return 0
		}
		a.out("Hosts:")
		for _, h := range hosts {
			a.out("  %s", sanitize(h))
		}
		if !opts.KeepOld && !opts.DryRun {
			a.out("Warning: other machines using the same old key will lose access when it is removed.")
		}
		if !opts.DryRun && !opts.Yes {
			ok, cerr := a.confirm(ctx, "Continue with all hosts? [y/N] ")
			if cerr != nil {
				a.errOut("ssh-upkey: %s", sanitize(cerr.Error()))
				return 1
			}
			if !ok {
				a.out("Cancelled.")
				return 0
			}
		}
		if !opts.DryRun {
			release, lerr := acquireLock(p)
			if lerr != nil {
				a.errOut("ssh-upkey: %s", sanitize(lerr.Error()))
				return 1
			}
			defer release()
		}
		if err := a.loadLocalCapabilities(ctx); err != nil {
			a.errOut("ssh-upkey: %s", sanitize(err.Error()))
			return 1
		}
		hadError := false
		for _, h := range hosts {
			if err := a.processHost(ctx, p, h, opts); err != nil {
				// Skips (no shell, unknown host key) are expected in --all;
				// only real failures make the command exit non-zero.
				if !isSkip(err) {
					hadError = true
				}
				a.reportHostError(h, err)
			}
		}
		if hadError {
			return 1
		}
		return 0
	}

	if err := a.loadLocalCapabilities(ctx); err != nil {
		a.errOut("ssh-upkey: %s", sanitize(err.Error()))
		return 1
	}
	if !opts.DryRun {
		release, lerr := acquireLock(p)
		if lerr != nil {
			a.errOut("ssh-upkey: %s", sanitize(lerr.Error()))
			return 1
		}
		defer release()
	}
	var herr error
	if opts.Rollback {
		herr = a.rollbackHost(ctx, p, opts.Host, opts)
	} else {
		herr = a.processHost(ctx, p, opts.Host, opts)
	}
	if herr != nil && !errors.Is(herr, errCancelled) {
		a.reportHostError(opts.Host, herr)
		return 1
	}
	return 0
}

func (a *App) reportHostError(host string, err error) {
	if isSkip(err) {
		a.out("%s: skipped: %s", sanitize(host), sanitize(err.Error()))
		return
	}
	a.errOut("%s: error: %s", sanitize(host), sanitize(err.Error()))
}

func (a *App) confirm(ctx context.Context, prompt string) (bool, error) {
	fmt.Fprint(a.Out, prompt)
	return a.readConfirmation(ctx)
}

func (a *App) askConfirm(ctx context.Context) (bool, error) {
	fmt.Fprint(a.Err, "Proceed? [y/N] ")
	return a.readConfirmation(ctx)
}

func (a *App) readConfirmation(ctx context.Context) (bool, error) {
	line, ok, err := readInputLineCtx(ctx, a.In)
	if err != nil {
		fmt.Fprintln(a.Err)
		return false, err
	}
	if !ok {
		fmt.Fprintln(a.Err)
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "j", "ja":
		return true, nil
	}
	return false, nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (a *App) targetSupported(t level.Target, view sshutil.ConfigView) bool {
	if !a.localKeys[t.KeyType] || !a.localAlgs[t.SigAlg] {
		return false
	}
	if containsStr(view.PKA, t.SigAlg) {
		return true
	}
	// OpenSSH < 8.5 called the option PubkeyAcceptedKeyTypes and listed RSA as
	// "ssh-rsa". localAlgs still has to confirm rsa-sha2-512 support.
	return view.LegacyPKA && t.KeyType == "ssh-rsa" && containsStr(view.PKA, "ssh-rsa")
}

func (a *App) supportedTargets(view sshutil.ConfigView, info sshutil.ServerInfo) []level.Target {
	var out []level.Target
	for _, t := range level.Targets() {
		if !a.targetSupported(t, view) {
			continue
		}
		if info.HasSigAlgs && !containsStr(info.SigAlgs, t.SigAlg) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func expandHomePath(path, home string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return home + path[1:]
	}
	return path
}

func resolveCurrentKey(ctx context.Context, ex Executor, home string, view sshutil.ConfigView, info sshutil.ServerInfo) (keyInfo, error) {
	want := sshutil.NormalizeFingerprint(info.Fingerprint)
	if want == "" {
		return keyInfo{}, errors.New("the ssh log is missing a fingerprint for the accepted key")
	}
	var found keyInfo
	haveFound := false
	add := func(kt string, blob []byte, path string) {
		if kt == "" || len(blob) == 0 {
			return
		}
		fp := authkeys.Fingerprint(blob)
		if fp != want {
			return
		}
		if !haveFound {
			found = keyInfo{keyType: kt, blob: blob, fp: fp, path: path}
			haveFound = true
			return
		}
		// Prefer a concrete IdentityFile path over an agent-only match so new
		// keys can be named after the original key file.
		if found.path == "" && path != "" {
			found.path = path
		}
	}
	if out, ok := agentBlobs(ctx, ex); ok {
		for _, line := range bytes.Split(out, []byte("\n")) {
			if kt, blob, ok := authkeys.ParsePublicKey(line); ok {
				add(kt, blob, "")
			}
		}
	}
	if haveFound && found.path != "" {
		return found, nil
	}
	paths := append([]string(nil), view.IdentityFiles...)
	if info.Ident != "" && info.Ident != "(null)" {
		paths = append(paths, info.Ident)
	}
	for _, raw := range paths {
		if haveFound && found.path != "" {
			break
		}
		path := expandHomePath(raw, home)
		loaded := false
		if data, err := os.ReadFile(path + ".pub"); err == nil {
			if kt, blob, ok := authkeys.ParsePublicKey(data); ok {
				loaded = true
				add(kt, blob, path)
			}
		}
		if haveFound && found.path != "" {
			break
		}
		if data, err := os.ReadFile(path); err == nil {
			if kt, blob, ok := authkeys.ParsePublicKey(data); ok {
				loaded = true
				add(kt, blob, path)
			}
		}
		if haveFound && found.path != "" {
			break
		}
		// Only run ssh-keygen -y when no public key could be read from files;
		// this avoids a process per default identity file on every host.
		if !loaded {
			if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
				res := ex.Run(ctx, nil, keygenBin, "-y", "-P", "", "-f", path)
				if res.OK() {
					if kt, blob, ok := authkeys.ParsePublicKey(res.Stdout); ok {
						add(kt, blob, path)
					}
				}
			}
		}
	}
	if haveFound {
		return found, nil
	}
	return keyInfo{}, fmt.Errorf("could not find the key with fingerprint %s in ssh-agent or IdentityFile", sanitize(want))
}

func isPostQuantumKex(alg string) bool {
	a := strings.ToLower(alg)
	return strings.Contains(a, "mlkem") || strings.Contains(a, "sntrup")
}

func (a *App) warnNonPQKex(host string, info sshutil.ServerInfo) {
	if info.KexAlg == "" || isPostQuantumKex(info.KexAlg) {
		return
	}
	a.errOut("%s: warning: key exchange uses %s (not post-quantum); ssh-upkey changes login keys only. See https://github.com/preslaviliev93/sshpq for post-quantum key exchange.",
		sanitize(host), sanitize(info.KexAlg))
}

func isCertificateType(kt string) bool {
	return strings.HasSuffix(kt, "-cert-v01@openssh.com") || strings.Contains(kt, "-cert")
}

func classifyMasterErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range []string{"Host key verification failed", "REMOTE HOST IDENTIFICATION HAS CHANGED"} {
		if strings.Contains(msg, s) {
			return skipf("unknown or changed host key (%s)", s)
		}
	}
	return err
}

func (a *App) printDryRun(host string, curDisplay string, candidates []level.Target, info sshutil.ServerInfo) {
	if len(candidates) == 0 {
		a.out("%s: %s (dry-run, no change)", sanitize(host), sanitize(curDisplay))
		return
	}
	t := candidates[0]
	if info.HasSigAlgs {
		a.out("%s: %s -> %s (dry-run)", sanitize(host), sanitize(curDisplay), sanitize(t.Display))
	} else {
		a.out("%s: %s -> trying %s (dry-run; server-sig-algs missing)", sanitize(host), sanitize(curDisplay), sanitize(t.Display))
	}
}
