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
	sshBinary             = "ssh"
	keygenBin             = "ssh-keygen"
	sshAddBin             = "ssh-add"
	dialTimeout           = 30 * time.Second
	controlPersistSeconds = 60
)

// master is the ControlMaster lifeline opened with the currently working key.
type master struct {
	host          string
	dir           string
	socket        string
	logPath       string
	info          sshutil.ServerInfo
	ex            Executor
	keepaliveIn   *os.File
	keepaliveProc Process
	keepaliveDone chan struct{}
	closed        bool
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
		// -f authenticates in the foreground (so a current-key passphrase can
		// be prompted) and then daemonizes the ControlMaster. The detached
		// master is no longer in the terminal's foreground process group, so
		// Ctrl-C reaches only ssh-upkey and its cleanup can still use the
		// lifeline through -O check / -S.
		"-f", "-vvv", "-M", "-N",
		"-S", socket,
		"-o", "ControlMaster=yes",
		"-o", fmt.Sprintf("ControlPersist=%d", controlPersistSeconds),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "FingerprintHash=sha256",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		host,
	}
	proc, err := ex.Start(context.WithoutCancel(ctx), outPath, logPath, sshBinary, args...)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	m := &master{host: host, dir: dir, socket: socket, logPath: logPath, ex: ex}

	// With -f the foreground ssh process exits after successful
	// authentication/fork; it does not represent the lifetime of the
	// background master.
	startDone := make(chan error, 1)
	go func() { startDone <- proc.Wait() }()
	startTimer := time.NewTimer(dialTimeout)
	defer startTimer.Stop()
	select {
	case <-ctx.Done():
		_ = proc.Kill()
		<-startDone
		m.cleanup()
		return nil, ctx.Err()
	case <-startTimer.C:
		_ = proc.Kill()
		<-startDone
		reason := m.failureReason()
		m.cleanup()
		return nil, fmt.Errorf("timed out while opening ControlMaster: %s", reason)
	case err := <-startDone:
		if err != nil {
			reason := m.failureReason()
			m.cleanup()
			return nil, errors.New(reason)
		}
	}

	// Parent exited 0: wait briefly for the daemonized master socket.
	readyTimer := time.NewTimer(10 * time.Second)
	defer readyTimer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.requestExit()
			m.cleanup()
			return nil, ctx.Err()
		case <-readyTimer.C:
			m.requestExit()
			reason := m.failureReason()
			m.cleanup()
			return nil, fmt.Errorf("timed out while opening ControlMaster: %s", reason)
		case <-ticker.C:
			if !m.socketAlive(ctx) {
				continue
			}
			logData, _ := readLimitedFile(logPath, 4<<20)
			m.info = sshutil.ParseDebugLog(logData)
			if m.info.Fingerprint == "" {
				m.requestExit()
				m.cleanup()
				return nil, errors.New("could not identify which key the server accepted")
			}
			// ControlPersist starts counting when no server channel is open.
			// Keep one lightweight session channel open for as long as this
			// process lives, so the timeout cannot expire while the user is
			// answering a prompt, and still fires after a kill -9.
			if err := m.startKeepalive(ctx); err != nil {
				m.requestExit()
				m.cleanup()
				return nil, fmt.Errorf("could not start ControlMaster keepalive: %w", err)
			}
			return m, nil
		}
	}
}

func (m *master) startKeepalive(ctx context.Context) error {
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	args := []string{
		"-T",
		"-S", m.socket,
		"-o", "ControlMaster=no",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ProxyCommand=false",
		"-o", "ConnectTimeout=15",
		"-o", "LogLevel=ERROR",
		m.host,
		"cat",
	}
	proc, err := m.ex.StartWithStdin(
		context.WithoutCancel(ctx), pr,
		filepath.Join(m.dir, "keepalive.out"),
		filepath.Join(m.dir, "keepalive.log"),
		sshBinary, args...,
	)
	_ = pr.Close()
	if err != nil {
		_ = pw.Close()
		return err
	}
	m.keepaliveIn = pw
	m.keepaliveProc = proc
	m.keepaliveDone = make(chan struct{})
	done := m.keepaliveDone
	go func() {
		_ = proc.Wait()
		close(done)
	}()
	return nil
}

func (m *master) stopKeepalive() {
	if m.keepaliveIn != nil {
		_ = m.keepaliveIn.Close()
		m.keepaliveIn = nil
	}
	if m.keepaliveProc != nil && m.keepaliveDone != nil {
		select {
		case <-m.keepaliveDone:
		case <-time.After(500 * time.Millisecond):
			_ = m.keepaliveProc.Kill()
			select {
			case <-m.keepaliveDone:
			case <-time.After(time.Second):
			}
		}
		m.keepaliveProc = nil
	}
}

func (m *master) failureReason() string {
	data, _ := readLimitedFile(m.logPath, 4<<20)
	if len(strings.TrimSpace(string(data))) == 0 {
		return "ssh failed"
	}
	return sshutil.ShortError(data)
}

func (m *master) socketAlive(ctx context.Context) bool {
	chkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res := m.ex.Run(chkCtx, nil, sshBinary, "-S", m.socket, "-O", "check", m.host)
	return res.OK()
}

func (m *master) requestExit() {
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.ex.Run(cctx, nil, sshBinary, "-S", m.socket, "-O", "exit", m.host)
}

func (m *master) cleanup() {
	m.stopKeepalive()
	if !m.closed {
		m.closed = true
		_ = os.RemoveAll(m.dir)
	}
}

// Close stops the daemonized ControlMaster and removes its temporary directory.
func (m *master) Close() {
	if m.closed {
		return
	}
	m.requestExit()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !m.socketAlive(context.Background()) {
			break
		}
		time.Sleep(50 * time.Millisecond)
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
