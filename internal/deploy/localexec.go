package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"frpdeck/internal/sshx"
)

// LocalHost is the address a service deployed on this machine is reached under
// when the request does not name the address others should use.
const LocalHost = "127.0.0.1"

// localRun runs one program to the end with stdin, and reports it the way an
// SSH session would.
type localRun func(ctx context.Context, stdin string, name string, args ...string) (sshx.Result, error)

// localExec is the machine frpdeck itself runs on, behind the command surface of
// an SSH session. The probe, the takeover and the whole deploy run unchanged
// against it, so a local deploy is checked exactly like a remote one. The
// privilege ladder is the same too: as root directly, through passwordless sudo,
// or through sudo with the password supplied.
type localExec struct {
	sudoPass  string
	root      bool
	noPass    bool
	sudoKnown bool     // whether passwordless sudo was tried already
	run       localRun // the process runner; tests answer in place of sudo
}

// NewLocalExec opens this machine for commands that need root with sudoPass.
func NewLocalExec(sudoPass string) *localExec {
	return &localExec{sudoPass: sudoPass, root: os.Geteuid() == 0, run: runLocalShell}
}

func (l *localExec) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	return l.RunInput(ctx, cmd, "")
}

func (l *localExec) RunInput(ctx context.Context, cmd, stdin string) (sshx.Result, error) {
	return l.run(ctx, stdin, "bash", "-c", cmd)
}

// RunSudo runs a command as root on this machine, in a login shell as the SSH
// session does.
func (l *localExec) RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error) {
	return l.sudo(ctx, cmd, password, true)
}

// sudo climbs the privilege ladder for cmd. Without login the command runs in a
// plain shell, for output that must not carry anything a profile prints.
func (l *localExec) sudo(ctx context.Context, cmd, password string, login bool) (sshx.Result, error) {
	shell := "-c"
	if login {
		shell = "-lc"
	}
	if l.root {
		return l.run(ctx, "", "bash", shell, cmd)
	}
	if !l.sudoKnown {
		res, err := l.run(ctx, "", "sudo", "-n", "true")
		switch {
		case errors.Is(err, exec.ErrNotFound):
			// No sudo at all: this user has no way to become root, which is the
			// condition the ladder reports next.
		case err != nil:
			return sshx.Result{}, err
		default:
			l.noPass = res.OK()
		}
		l.sudoKnown = true
	}
	if l.noPass {
		return l.run(ctx, "", "sudo", "-n", "--", "bash", shell, cmd)
	}
	if password == "" {
		return sshx.Result{}, localSudoError{sshx.ErrSudoPasswordRequired}
	}
	// -S reads the password from stdin; nothing of it shows up in the process
	// list. The command itself gets no stdin: should sudo not ask for the
	// password (it was given a moment ago), the line is dropped and not read.
	res, err := l.run(ctx, password+"\n", "sudo", "-S", "-p", "", "--", "bash", "-c",
		fmt.Sprintf("exec bash %s %s </dev/null", shell, sq(cmd)))
	if err != nil {
		return res, err
	}
	if !res.OK() && sshx.LooksLikeSudoAuthError(res.Stderr) {
		return res, localSudoError{sshx.ErrSudoDenied}
	}
	return res, nil
}

// localSudoError says for this machine what the sshx conditions say for a remote
// one; errors.Is still recognises the underlying condition.
type localSudoError struct{ err error }

func (e localSudoError) Error() string {
	switch {
	case errors.Is(e.err, sshx.ErrSudoPasswordRequired):
		return "本机部署需要 root 权限：当前用户不是 root，也没有免密 sudo，请提供 sudo 密码（或以 root 身份运行 frpdeck）"
	case errors.Is(e.err, sshx.ErrSudoDenied):
		return "本机 sudo 密码错误，或当前用户没有 sudo 权限"
	}
	return "本机: " + e.err.Error()
}

func (e localSudoError) Unwrap() error { return e.err }

// Upload places the content of r at path on this machine.
func (l *localExec) Upload(ctx context.Context, r io.Reader, path string, mode os.FileMode) error {
	return writeLocalFile(path, r, mode)
}

// WriteFile writes a file, as the running user or, with sudo, as root.
func (l *localExec) WriteFile(ctx context.Context, path string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error {
	if !sudo {
		return writeLocalFile(path, bytes.NewReader(content), mode)
	}
	if l.root {
		return writeLocalFile(path, bytes.NewReader(content), mode)
	}
	tmp, err := os.CreateTemp("", "frpdeck-*-"+filepath.Base(path))
	if err != nil {
		return err
	}
	name := tmp.Name()
	// The temp file lives only as long as the install needs it.
	defer os.Remove(name)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	res, err := l.sudo(ctx, fmt.Sprintf("mkdir -p %s && install -m %04o %s %s", sq(filepath.Dir(path)), mode.Perm(), sq(name), sq(path)), sudoPass, false)
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("install %s failed: %s", path, res.Output())
	}
	return nil
}

// ReadFile returns the content of path, read as root when sudo is set.
func (l *localExec) ReadFile(ctx context.Context, path string, sudo bool, sudoPass string) (string, error) {
	if !sudo || l.root {
		b, err := os.ReadFile(path)
		return string(b), err
	}
	res, err := l.sudo(ctx, "cat "+sq(path), sudoPass, false)
	if err != nil {
		return "", err
	}
	if !res.OK() {
		return "", fmt.Errorf("%s", res.Output())
	}
	return res.Stdout, nil
}

func (l *localExec) Close() error { return nil }

func writeLocalFile(path string, r io.Reader, mode os.FileMode) error {
	_ = os.MkdirAll(filepath.Dir(path), 0o755) // best effort: the parent may exist
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// runLocalShell runs a program to the end and reports it like an SSH session
// would: the exit status with both output streams, or an error when it could not
// run or was cancelled. A cancelled command takes its children with it.
func runLocalShell(ctx context.Context, stdin string, name string, args ...string) (sshx.Result, error) {
	c := exec.Command(name, args...)
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	c.Stdin = strings.NewReader(stdin)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// The process starts in the goroutine that may have to kill it. Start is
	// what sets c.Process, so a reader on another goroutine would race with it.
	if err := ctx.Err(); err != nil {
		return sshx.Result{}, err
	}
	if err := c.Start(); err != nil {
		return sshx.Result{}, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	var err error
	select {
	case <-ctx.Done():
		// The whole process group: the program and whatever it started.
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		<-done
		return sshx.Result{}, ctx.Err()
	case err = <-done:
	}
	res := sshx.Result{Stdout: out.String(), Stderr: errOut.String()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// LocalFacts reports this machine the way an SSH connection test reports a
// remote one: "os|arch|user|path of systemctl", or an error.
func LocalFacts(ctx context.Context) ([]string, error) {
	lx := NewLocalExec("")
	res, err := lx.Run(ctx, `printf '%s|%s|%s|%s' "$(uname -s)" "$(uname -m)" "$(whoami)" "$(command -v systemctl || true)"`)
	if err != nil {
		return nil, fmt.Errorf("探测本机系统失败: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("探测本机系统失败: %s", res.Output())
	}
	parts := strings.Split(strings.TrimSpace(res.Stdout), "|")
	if len(parts) < 4 {
		return nil, fmt.Errorf("无法解析本机平台信息: %q", res.Stdout)
	}
	return parts, nil
}
