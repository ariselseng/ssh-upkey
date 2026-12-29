package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// buildRemoteCommand makes one string that the remote login shell parses into
// "sh -c <script> sh <quoted args...>". Every value is single-quoted.
func buildRemoteCommand(script string, args []string) string {
	parts := []string{"sh", "-c", shellQuote(script), "sh"}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// remoteSession is the boundary between orchestration and a remote host.
// Production uses *master backed by system ssh; unit tests can inject a fake.
type remoteSession interface {
	Info() sshutil.ServerInfo
	Hello(ctx context.Context, nonce string) (string, error)
	ReadFile(ctx context.Context, path string) ([]byte, error)
	Backup(ctx context.Context, target, backup string) error
	AtomicWrite(ctx context.Context, target string, data []byte) error
	Close()
}

const scriptHello = `
printf '%s\n' "$1"
printf '%s\n' "$HOME"
`

const scriptReadAuthorized = `
set -eu
[ -e "$1" ] || exit 44
cat "$1"
`

const scriptBackupAuthorized = `
set -eu
umask 077
[ ! -e "$2" ] || exit 17
( set -C; : > "$2" ) || exit 17
if ! cat "$1" > "$2"; then
  rm -f "$2"
  exit 1
fi
`

const scriptAtomicWrite = `
set -eu
umask 077
target=$1
expected=$2
n=0
while [ -L "$target" ]; do
  n=$((n + 1))
  [ "$n" -le 40 ] || exit 30
  link=$(readlink "$target") || exit 31
  case $link in
    /*) target=$link ;;
    *) target=$(dirname "$target")/$link ;;
  esac
done
[ ! -d "$target" ] || exit 32
if [ -e "$target" ] && [ ! -f "$target" ]; then
  exit 32
fi
dir=$(dirname "$target")
base=$(basename "$target")
tmp=$(mktemp "$dir/.$base.upkey.XXXXXX") || exit 33
trap 'rm -f "$tmp"' 0
trap 'rm -f "$tmp"; exit 1' 1 2 15
if [ -e "$target" ]; then
  cp -p "$target" "$tmp" || exit 34
fi
cat > "$tmp" || exit 35
size=$(wc -c < "$tmp") || exit 36
size=$(printf '%s' "$size" | tr -d ' ')
[ "$size" = "$expected" ] || exit 37
if [ ! -e "$target" ]; then
  chmod 600 "$tmp" || exit 38
fi
mv -f "$tmp" "$target" || exit 39
`

func sshConfigView(ctx context.Context, ex Executor, host string) (sshutil.ConfigView, error) {
	res := ex.Run(ctx, nil, sshBinary, "-G", host)
	if !res.OK() {
		if res.Err != nil {
			return sshutil.ConfigView{}, res.Err
		}
		return sshutil.ConfigView{}, errors.New(sshutil.ShortError(res.Stderr))
	}
	return sshutil.ParseConfigView(res.Stdout), nil
}

func remoteHello(ctx context.Context, m *master, nonce string) (string, error) {
	res := m.Remote(ctx, scriptHello, []string{nonce}, nil)
	if !res.OK() {
		if res.Err != nil {
			return "", res.Err
		}
		return "", fmt.Errorf("remote command failed (exit code %d)", res.ExitCode)
	}
	lines := strings.Split(string(res.Stdout), "\n")
	for i, l := range lines {
		if l == nonce && i+1 < len(lines) {
			home := lines[i+1]
			if home == "" || !strings.HasPrefix(home, "/") || hasControl(home) {
				return "", errors.New("the server reported an invalid home directory")
			}
			return home, nil
		}
	}
	return "", errors.New("the server did not respond to the shell test (no regular shell?)")
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func remoteReadFile(ctx context.Context, m *master, path string) ([]byte, error) {
	res := m.Remote(ctx, scriptReadAuthorized, []string{path}, nil)
	if !res.OK() {
		if res.Err != nil {
			return nil, res.Err
		}
		if res.ExitCode == 44 {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("could not read authorized_keys (exit code %d)", res.ExitCode)
	}
	return res.Stdout, nil
}

func remoteBackup(ctx context.Context, m *master, target, backup string) error {
	res := m.Remote(ctx, scriptBackupAuthorized, []string{target, backup}, nil)
	if !res.OK() {
		if res.Err != nil {
			return res.Err
		}
		return fmt.Errorf("could not create backup (exit code %d)", res.ExitCode)
	}
	return nil
}

func remoteAtomicWrite(ctx context.Context, m *master, target string, data []byte) error {
	res := m.Remote(ctx, scriptAtomicWrite, []string{target, fmt.Sprintf("%d", len(data))}, data)
	if !res.OK() {
		if res.Err != nil {
			return res.Err
		}
		return fmt.Errorf("could not write authorized_keys atomically (exit code %d)", res.ExitCode)
	}
	return nil
}

// remoteSession implementation for the real ControlMaster-backed host.

func (m *master) Info() sshutil.ServerInfo { return m.info }

func (m *master) Hello(ctx context.Context, nonce string) (string, error) {
	return remoteHello(ctx, m, nonce)
}

func (m *master) ReadFile(ctx context.Context, path string) ([]byte, error) {
	return remoteReadFile(ctx, m, path)
}

func (m *master) Backup(ctx context.Context, target, backup string) error {
	return remoteBackup(ctx, m, target, backup)
}

func (m *master) AtomicWrite(ctx context.Context, target string, data []byte) error {
	return remoteAtomicWrite(ctx, m, target, data)
}
