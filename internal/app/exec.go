package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

const (
	maxStdout = 16 << 20
	maxStderr = 8 << 20
)

// ErrOutputTooLarge is returned when a command produces more output than the
// safety cap.
var ErrOutputTooLarge = errors.New("command produced too much output")

// Result is the outcome of a command. Err is non-nil only for start failures,
// context cancellation or output overflow; a non-zero exit has Err == nil and
// ExitCode set.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Err      error
}

// OK reports whether the command ran and exited successfully.
func (r Result) OK() bool { return r.Err == nil && r.ExitCode == 0 }

// Process is a started background process.
type Process interface {
	Wait() error
	Kill() error
}

// Executor runs external commands. The real implementation is RealExecutor;
// tests can inject a fake.
type Executor interface {
	Run(ctx context.Context, stdin []byte, name string, args ...string) Result
	// RunInteractive inherits the user's terminal. If capture is true, stdout
	// and stderr are captured instead of written to the terminal (stdin is
	// still inherited so ssh-keygen can prompt via /dev/tty).
	RunInteractive(ctx context.Context, capture bool, name string, args ...string) Result
	Start(ctx context.Context, stdoutPath, stderrPath, name string, args ...string) (Process, error)
	// StartWithStdin is like Start, with stdin connected to the given reader.
	StartWithStdin(ctx context.Context, stdin io.Reader, stdoutPath, stderrPath, name string, args ...string) (Process, error)
}

type limitBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	remain := l.max - l.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			l.buf.Write(p[:remain])
			l.overflow = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.overflow = true
	}
	return len(p), nil
}

// RealExecutor runs system binaries via os/exec without a local shell.
type RealExecutor struct{}

// Run executes name with args and optional stdin bytes.
func (RealExecutor) Run(ctx context.Context, stdin []byte, name string, args ...string) Result {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out := &limitBuffer{max: maxStdout}
	errb := &limitBuffer{max: maxStderr}
	cmd.Stdout = out
	cmd.Stderr = errb
	err := cmd.Run()
	res := Result{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
			res.Err = err
		}
	}
	if out.overflow || errb.overflow {
		res.Err = ErrOutputTooLarge
	}
	return res
}

// RunInteractive runs name with the user's stdin (or nil for /dev/null).
func (RealExecutor) RunInteractive(ctx context.Context, capture bool, name string, args ...string) Result {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = os.Stdin
	out := &limitBuffer{max: maxStdout}
	errb := &limitBuffer{max: maxStderr}
	if capture {
		cmd.Stdout = out
		// Tee stderr so interactive prompts from ssh-keygen -y remain visible
		// while the text is also captured for error messages.
		cmd.Stderr = io.MultiWriter(errb, os.Stderr)
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	err := cmd.Run()
	res := Result{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
			res.Err = err
		}
	}
	if out.overflow || errb.overflow {
		res.Err = ErrOutputTooLarge
	}
	return res
}

type realProcess struct{ cmd *exec.Cmd }

func (p realProcess) Wait() error { return p.cmd.Wait() }
func (p realProcess) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

// Start launches a background process with stdout/stderr redirected to files.
func (RealExecutor) Start(ctx context.Context, stdoutPath, stderrPath, name string, args ...string) (Process, error) {
	return RealExecutor{}.StartWithStdin(ctx, nil, stdoutPath, stderrPath, name, args...)
}

// StartWithStdin launches a background process with stdin connected to stdin.
func (RealExecutor) StartWithStdin(ctx context.Context, stdin io.Reader, stdoutPath, stderrPath, name string, args ...string) (Process, error) {
	outF, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	errF, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = outF.Close()
		return nil, err
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Stdout = outF
	cmd.Stderr = errF
	if err := cmd.Start(); err != nil {
		_ = outF.Close()
		_ = errF.Close()
		return nil, fmt.Errorf("could not start %s: %w", name, err)
	}
	// The child has its own descriptors now.
	_ = outF.Close()
	_ = errF.Close()
	return realProcess{cmd: cmd}, nil
}
