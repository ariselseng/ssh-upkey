package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ariselseng/ssh-upkey/internal/authkeys"
	"github.com/ariselseng/ssh-upkey/internal/fsutil"
	"github.com/ariselseng/ssh-upkey/internal/level"
)

type keyInfo struct {
	path    string
	keyType string
	blob    []byte
	fp      string
}

func validateManagedKey(t level.Target, blob []byte) error {
	kt, err := authkeys.KeyTypeFromBlob(blob)
	if err != nil {
		return err
	}
	if kt != t.KeyType {
		return fmt.Errorf("key has type %s, expected %s", kt, t.KeyType)
	}
	if t.KeyType == "ssh-rsa" {
		bits, err := authkeys.RSABits(blob)
		if err != nil {
			return err
		}
		if bits != t.KeygenBits {
			return fmt.Errorf("RSA key is %d bits, expected %d", bits, t.KeygenBits)
		}
	}
	return nil
}

func parsePubFile(path string) (string, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	kt, blob, ok := authkeys.ParsePublicKey(data)
	if !ok {
		return "", nil, fmt.Errorf("invalid public key in %s", path)
	}
	return kt, blob, nil
}

func derivePublic(ctx context.Context, ex Executor, keyPath string) (keyType string, blob []byte, err error) {
	res := ex.RunInteractive(ctx, true, keygenBin, "-y", "-f", keyPath)
	if !res.OK() {
		msg := "ssh-keygen -y failed"
		if res.Err != nil {
			msg = res.Err.Error()
		} else if len(res.Stderr) > 0 {
			msg = firstLineSanitized(res.Stderr)
		}
		return "", nil, fmt.Errorf("could not derive public key for %s: %s", keyPath, msg)
	}
	kt, blob, ok := authkeys.ParsePublicKey(res.Stdout)
	if !ok {
		return "", nil, fmt.Errorf("ssh-keygen -y returned an invalid key for %s", keyPath)
	}
	return kt, blob, nil
}

func firstLineSanitized(b []byte) string {
	s := string(b)
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			s = s[:i]
			break
		}
	}
	return sanitize(s)
}

// derivedKeyPath places a generated key next to the original key, using the
// original file name plus a level suffix, e.g. laptop_server_ecdsa-p384.
func derivedKeyPath(originalBase string, t level.Target) string {
	return originalBase + "_" + t.Display
}

// proposedKeyPath proposes where a key for target should live. If the original
// key uses an OpenSSH default file name (id_rsa, id_ed25519, ...), the standard
// default name for the target algorithm in the same directory is proposed.
// Otherwise the original name plus a level suffix is proposed.
func proposedKeyPath(home, curPath, curKeyType string, t level.Target) string {
	base := originalKeyBase(home, curPath, curKeyType)
	if level.IsDefaultKeyFileBase(filepath.Base(base)) {
		dir := filepath.Dir(base)
		defaultPath := filepath.Join(dir, level.DefaultFileBase(t))
		if keyPathFreeOrReusable(defaultPath, t) {
			return defaultPath
		}
		primary := defaultPath
		if alt := level.AlternateDefaultFileBase(t); alt != "" {
			altPath := filepath.Join(dir, alt)
			if keyPathFreeOrReusable(altPath, t) {
				return altPath
			}
			primary = altPath
		}
		for i := 2; i < 100; i++ {
			candidate := fmt.Sprintf("%s_%d", primary, i)
			if keyPathFreeOrReusable(candidate, t) {
				return candidate
			}
		}
		return primary
	}
	primary := derivedKeyPath(base, t)
	if keyPathFreeOrReusable(primary, t) {
		return primary
	}
	for i := 2; i < 100; i++ {
		candidate := fmt.Sprintf("%s_%d", primary, i)
		if keyPathFreeOrReusable(candidate, t) {
			return candidate
		}
	}
	return primary
}

// keyPathFreeOrReusable reports whether p can be used for a new target key:
// either neither p nor p.pub exists, or both exist and already hold a valid
// target key that can be reused.
func keyPathFreeOrReusable(p string, t level.Target) bool {
	_, privErr := os.Lstat(p)
	_, pubErr := os.Lstat(p + ".pub")
	privExists := privErr == nil
	pubExists := pubErr == nil
	if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
		return false
	}
	if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
		return false
	}
	if !privExists && !pubExists {
		return true
	}
	if !privExists || !pubExists {
		return false
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	_, blob, err := parsePubFile(p + ".pub")
	if err != nil {
		return false
	}
	return validateManagedKey(t, blob) == nil
}

// originalKeyBase returns the stable key prefix for a host: the original
// IdentityFile path with any previously added level suffix removed.
func originalKeyBase(home, curPath, curKeyType string) string {
	legacyDir := filepath.Join(home, ".ssh", "upkey", "keys") + string(filepath.Separator)
	if curPath != "" {
		p := expandHomePath(curPath, home)
		p = strings.TrimSuffix(p, ".pub")
		if !filepath.IsAbs(p) {
			p = filepath.Join(home, p)
		}
		if !strings.HasPrefix(p, legacyDir) {
			for _, target := range level.Targets() {
				suffix := "_" + target.Display
				if strings.HasSuffix(p, suffix) {
					return strings.TrimSuffix(p, suffix)
				}
			}
			return p
		}
	}
	return filepath.Join(home, ".ssh", level.KeyFileBase(curKeyType))
}

// ensureManagedKey returns the managed key at keyPath for a target level,
// generating it interactively if it does not exist. It never overwrites or
// deletes a local key. For encrypted keys it makes sure the key is loaded in
// ssh-agent so the BatchMode verification connection can use it.
func ensureManagedKey(ctx context.Context, ex Executor, keyPath string, t level.Target) (keyInfo, error) {
	pubPath := keyPath + ".pub"

	if _, err := os.Lstat(keyPath); err == nil {
		fi, serr := os.Stat(keyPath)
		if serr != nil {
			return keyInfo{}, serr
		}
		if fi.IsDir() {
			return keyInfo{}, fmt.Errorf("%s is a directory", keyPath)
		}
		kt, blob, perr := parsePubFile(pubPath)
		if errors.Is(perr, os.ErrNotExist) {
			kt, blob, perr = derivePublic(ctx, ex, keyPath)
			if perr != nil {
				return keyInfo{}, perr
			}
			if werr := fsutil.WriteFileAtomic(pubPath, authkeys.PublicKeyLine(kt, blob), 0o644); werr != nil {
				return keyInfo{}, werr
			}
		} else if perr != nil {
			return keyInfo{}, perr
		}
		if err := validateManagedKey(t, blob); err != nil {
			return keyInfo{}, fmt.Errorf("existing key %s cannot be used: %w", keyPath, err)
		}
		ki := keyInfo{path: keyPath, keyType: kt, blob: blob, fp: authkeys.Fingerprint(blob)}
		if err := ensureUsableForBatch(ctx, ex, ki); err != nil {
			return keyInfo{}, err
		}
		return ki, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return keyInfo{}, err
	}

	// The private key is missing. Never overwrite an orphaned public key.
	if _, err := os.Lstat(pubPath); err == nil {
		return keyInfo{}, fmt.Errorf("%s exists without a private key; refusing to overwrite", pubPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return keyInfo{}, err
	}
	keyDir := filepath.Dir(keyPath)
	if err := ensureDir(keyDir); err != nil {
		return keyInfo{}, err
	}
	tmpDir, err := os.MkdirTemp(keyDir, ".ssh-upkey-new-")
	if err != nil {
		return keyInfo{}, err
	}
	defer os.RemoveAll(tmpDir)
	tmpKey := filepath.Join(tmpDir, "key")
	args := []string{"-q", "-t", t.KeygenType}
	if t.KeygenBits > 0 {
		args = append(args, "-b", strconv.Itoa(t.KeygenBits))
	}
	args = append(args, "-C", "ssh-upkey "+t.Display, "-f", tmpKey)
	res := ex.RunInteractive(ctx, false, keygenBin, args...)
	if !res.OK() {
		if res.Err != nil {
			return keyInfo{}, res.Err
		}
		return keyInfo{}, fmt.Errorf("ssh-keygen failed (exit code %d); no key was saved", res.ExitCode)
	}
	kt, blob, err := parsePubFile(tmpKey + ".pub")
	if err != nil {
		return keyInfo{}, err
	}
	if err := validateManagedKey(t, blob); err != nil {
		return keyInfo{}, err
	}
	if err := os.Chmod(tmpKey, 0o600); err != nil {
		return keyInfo{}, err
	}
	if err := os.Chmod(tmpKey+".pub", 0o644); err != nil {
		return keyInfo{}, err
	}
	// Link atomically without replacing anything that may already exist.
	if err := os.Link(tmpKey, keyPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return keyInfo{}, fmt.Errorf("%s was created concurrently; try again", keyPath)
		}
		return keyInfo{}, err
	}
	if err := os.Link(tmpKey+".pub", pubPath); err != nil {
		// The private key stays; the next run can derive the public key.
		return keyInfo{}, fmt.Errorf("private key was saved in %s, but the public key could not be saved: %w", keyPath, err)
	}
	ki := keyInfo{path: keyPath, keyType: kt, blob: blob, fp: authkeys.Fingerprint(blob)}
	if err := ensureUsableForBatch(ctx, ex, ki); err != nil {
		return keyInfo{}, err
	}
	return ki, nil
}

func agentBlobs(ctx context.Context, ex Executor) ([]byte, bool) {
	res := ex.Run(ctx, nil, sshAddBin, "-L")
	if res.Err != nil {
		return nil, false
	}
	return res.Stdout, res.ExitCode == 0
}

func agentHas(ctx context.Context, ex Executor, blob []byte) bool {
	out, ok := agentBlobs(ctx, ex)
	if !ok {
		return false
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		kt, b, ok := authkeys.ParsePublicKey(line)
		if ok && kt != "" && bytes.Equal(b, blob) {
			return true
		}
	}
	return false
}

// ensureUsableForBatch makes sure a new key can authenticate with BatchMode=yes.
// Unencrypted keys work directly. Encrypted keys must be in ssh-agent; if not,
// ssh-add is run interactively so the user can enter the passphrase.
func ensureUsableForBatch(ctx context.Context, ex Executor, ki keyInfo) error {
	if agentHas(ctx, ex, ki.blob) {
		return nil
	}
	// An unencrypted private key can be read with an empty passphrase and does
	// not need an agent.
	res := ex.Run(ctx, nil, keygenBin, "-y", "-P", "", "-f", ki.path)
	if res.OK() {
		return nil
	}
	add := ex.RunInteractive(ctx, false, sshAddBin, ki.path)
	if !add.OK() {
		return fmt.Errorf("key %s is passphrase-protected and must be in ssh-agent for the BatchMode test; ssh-add failed", ki.path)
	}
	if !agentHas(ctx, ex, ki.blob) {
		return fmt.Errorf("key %s was not found in ssh-agent after ssh-add", ki.path)
	}
	return nil
}

// readInputLine reads one line byte by byte without read-ahead, so a shared
// os.Stdin can still be used by subsequent ssh-keygen/ssh-add prompts.
func readInputLine(r io.Reader) (string, bool) {
	if r == nil {
		return "", false
	}
	var b []byte
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				return string(b), true
			}
			if one[0] != '\r' {
				b = append(b, one[0])
			}
		}
		if err != nil {
			if len(b) > 0 {
				return string(b), true
			}
			return "", false
		}
	}
}

// readInputLineCtx reads one line without read-ahead but can be interrupted by
// context cancellation (for example Ctrl-C while a prompt is waiting).
func readInputLineCtx(ctx context.Context, r io.Reader) (string, bool, error) {
	type lineResult struct {
		line string
		ok   bool
	}
	ch := make(chan lineResult, 1)
	go func() {
		line, ok := readInputLine(r)
		ch <- lineResult{line: line, ok: ok}
	}()
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case res := <-ch:
		return res.line, res.ok, nil
	}
}

// promptKeyPath shows the proposed key path and lets the user accept it or
// enter another one before any key is created or server mutation occurs.
func (a *App) promptKeyPath(ctx context.Context, target level.Target, proposed string) (string, error) {
	for {
		fmt.Fprintf(a.Err, "Key path for %s [%s] (Enter to accept, or enter another path): ", target.Display, proposed)
		line, ok, err := readInputLineCtx(ctx, a.In)
		if err != nil {
			fmt.Fprintln(a.Err)
			return "", err
		}
		if !ok || strings.TrimSpace(line) == "" {
			if !ok {
				fmt.Fprintln(a.Err)
			}
			return proposed, nil
		}
		p := strings.TrimSpace(line)
		p = expandHomePath(p, a.Home)
		if !filepath.IsAbs(p) {
			p = filepath.Join(a.Home, p)
		}
		p = strings.TrimSuffix(p, ".pub")
		if p == "" || hasControl(p) {
			fmt.Fprintln(a.Err, "Invalid key path: control characters are not allowed. Try again.")
			continue
		}
		p = filepath.Clean(p)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			fmt.Fprintf(a.Err, "%s is a directory. Try again.\n", p)
			continue
		}
		return p, nil
	}
}
