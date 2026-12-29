package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

const (
	sshBinary   = "ssh"
	keygenBin   = "ssh-keygen"
	sshAddBin   = "ssh-add"
	dialTimeout = 30 * time.Second
)

// master is the ControlMaster lifeline opened with the currently working key.
type master struct {
	host    string
	dir     string
	socket  string
	logPath string
	proc    Process
	done    chan struct{}
	info    sshutil.ServerInfo
	ex      Executor
	closed  bool
}

func readLimitedFile(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > max {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		buf := make([]byte, max)
		n, _ := f.Read(buf)
		return buf[:n], nil
	}
	return os.ReadFile(path)
}

func (a *App) openRemote(ctx context.Context, host string) (remoteSession, error) {
	if a.dialRemote != nil {
		return a.dialRemote(ctx, a.Ex, host)
	}
	return openMaster(ctx, a.Ex, host)
}

func openMaster(ctx context.Context, ex Executor, host string) (*master, error) {
	dir, err := os.MkdirTemp("", "ssh-upkey-ctl-")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "s")
	logPath := filepath.Join(dir, "log")
	outPath := filepath.Join(dir, "out")
	args := []string{
		"-vvv", "-M", "-N",
		"-S", socket,
		"-o", "ControlMaster=yes",
		"-o", "ControlPersist=no",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "FingerprintHash=sha256",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		host,
	}
	// The master is the lifeline and must survive cancellation of the main
	// request context so cleanup/rollback can still run after Ctrl-C. Its
	// lifetime is managed explicitly by abort/Close.
	proc, err := ex.Start(context.WithoutCancel(ctx), outPath, logPath, sshBinary, args...)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	m := &master{
		host: host, dir: dir, socket: socket, logPath: logPath,
		proc: proc, done: make(chan struct{}), ex: ex,
	}
	go func() {
		_ = proc.Wait()
		close(m.done)
	}()

	deadline := time.NewTimer(dialTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.abort()
			m.cleanup()
			return nil, ctx.Err()
		case <-m.done:
			reason := m.failureReason()
			m.cleanup()
			return nil, errors.New(reason)
		case <-deadline.C:
			m.abort()
			reason := m.failureReason()
			m.cleanup()
			return nil, fmt.Errorf("timed out while opening ControlMaster: %s", reason)
		case <-ticker.C:
			chkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			res := ex.Run(chkCtx, nil, sshBinary, "-S", socket, "-O", "check", host)
			cancel()
			if !res.OK() {
				continue
			}
			// Make sure the process didn't die in the same instant.
			select {
			case <-m.done:
				reason := m.failureReason()
				m.cleanup()
				return nil, errors.New(reason)
			default:
			}
			logData, _ := readLimitedFile(logPath, 4<<20)
			m.info = sshutil.ParseDebugLog(logData)
			if m.info.Fingerprint == "" {
				m.abort()
				m.cleanup()
				return nil, errors.New("could not identify which key the server accepted")
			}
			return m, nil
		}
	}
}

func (m *master) failureReason() string {
	data, _ := readLimitedFile(m.logPath, 4<<20)
	if len(strings.TrimSpace(string(data))) == 0 {
		return "ssh failed"
	}
	return sshutil.ShortError(data)
}

func (m *master) abort() {
	select {
	case <-m.done:
	default:
		_ = m.proc.Kill()
		select {
		case <-m.done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (m *master) cleanup() {
	if !m.closed {
		m.closed = true
		_ = os.RemoveAll(m.dir)
	}
}

// Close ends the master and removes its temporary directory.
func (m *master) Close() {
	if m.closed {
		return
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = m.ex.Run(cctx, nil, sshBinary, "-S", m.socket, "-O", "exit", m.host)
	cancel()
	select {
	case <-m.done:
	case <-time.After(3 * time.Second):
		_ = m.proc.Kill()
		select {
		case <-m.done:
		case <-time.After(2 * time.Second):
		}
	}
	m.cleanup()
}

// Remote runs a POSIX sh helper through the existing ControlMaster. If the
// master is gone the connection fails instead of falling back to a new one.
func (m *master) Remote(ctx context.Context, script string, args []string, stdin []byte) Result {
	// Verify the lifeline is alive first. ProxyCommand=false below is only a
	// second guard against accidentally opening a fresh direct connection.
	chk := m.ex.Run(ctx, nil, sshBinary, "-S", m.socket, "-O", "check", m.host)
	if !chk.OK() {
		return Result{ExitCode: -1, Err: errors.New("the ControlMaster session is no longer active")}
	}
	remote := buildRemoteCommand(script, args)
	sshArgs := []string{
		"-T",
		"-S", m.socket,
		"-o", "ControlMaster=no",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ProxyCommand=false",
		"-o", "ConnectTimeout=15",
		m.host,
		remote,
	}
	return m.ex.Run(ctx, stdin, sshBinary, sshArgs...)
}
