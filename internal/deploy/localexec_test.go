package deploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// needsLocalShell skips where a local bash cannot run.
func needsLocalShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("runs programs on this machine")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
}

// noRootHere opens this machine with sudo already found unavailable: commands
// run for real, as the test user, and a command needing root fails the way it
// does for a user without passwordless sudo. Nothing called sudo to find out.
func noRootHere() *localExec {
	lx := NewLocalExec("")
	lx.root = false
	lx.sudoKnown, lx.noPass = true, false
	return lx
}

// useLocalOpener makes the deploy code open this machine through open for the
// duration of the test.
func useLocalOpener(t *testing.T, open func(string) session) {
	t.Helper()
	old := openLocal
	openLocal = open
	t.Cleanup(func() { openLocal = old })
}

func TestLocalExecRun(t *testing.T) {
	needsLocalShell(t)
	lx := NewLocalExec("")
	ctx := context.Background()

	res, err := lx.Run(ctx, "echo out; echo err >&2; exit 3")
	if err != nil || res.ExitCode != 3 || res.Stdout != "out\n" || res.Stderr != "err\n" {
		t.Errorf("exit status and streams = %+v, %v", res, err)
	}
	// A command that does not exist is an exit status, not a failure to run.
	if res, err = lx.Run(ctx, "frpdeck-no-such-command"); err != nil || res.ExitCode != 127 {
		t.Errorf("missing command = %+v, %v", res, err)
	}
	// stdin reaches the command, and only that command.
	res, err = lx.RunInput(ctx, `read -r a; read -r x; echo "$a|got=$x"`, "first line\nsecond line\n")
	if err != nil || res.Stdout != "first line|got=second line\n" {
		t.Errorf("stdin: %+v %v", res, err)
	}
	if res, err = lx.Run(ctx, "cat"); err != nil || res.Stdout != "" {
		t.Errorf("stdin was left over for the next command: %+v %v", res, err)
	}
	// Each command runs in a shell of its own.
	if _, err = lx.Run(ctx, "export FRPDECK_TEST_VARIABLE=1"); err != nil {
		t.Fatal(err)
	}
	if res, err = lx.Run(ctx, `echo "[${FRPDECK_TEST_VARIABLE:-unset}]"`); err != nil || res.Stdout != "[unset]\n" {
		t.Errorf("a variable leaked between commands: %q %v", res.Stdout, err)
	}
}

func TestLocalExecCancelEndsTheWholeProcessGroup(t *testing.T) {
	needsLocalShell(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	lx := NewLocalExec("")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := lx.Run(ctx, `sleep 60 & echo $! > '`+pidFile+`'; wait`)
		done <- err
	}()
	deadline, pid := time.Now().Add(5*time.Second), 0
	for time.Now().Before(deadline) && pid == 0 {
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("the command never started its child")
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	})
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled command reported %v", err)
	}
	for deadline = time.Now().Add(3 * time.Second); time.Now().Before(deadline) && processAlive(pid); {
		time.Sleep(10 * time.Millisecond)
	}
	if processAlive(pid) {
		t.Errorf("the child outlived the cancelled command (pid %d)", pid)
	}
}

func TestLocalExecCancelledBeforeItStartsRunsNothing(t *testing.T) {
	needsLocalShell(t)
	lx := NewLocalExec("")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	marker := filepath.Join(t.TempDir(), "ran")

	res, err := lx.Run(ctx, "echo ran > '"+marker+"'")
	if !errors.Is(err, context.Canceled) || res != (sshx.Result{}) {
		t.Errorf("a command cancelled beforehand = %+v, %v", res, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the command ran although it had been cancelled: %v", err)
	}
}

// scriptedSudo plays sudo for the ladder: "passwordless" answers whether `sudo
// -n true` would pass, and a password is checked against what arrives on stdin.
type scriptedSudo struct {
	passwordless bool
	password     string
	noSudo       bool     // there is no sudo to run at all
	calls        []string // the program with its args, and the first line of its stdin
}

func (s *scriptedSudo) run(ctx context.Context, stdin string, name string, args ...string) (sshx.Result, error) {
	line, _, _ := strings.Cut(stdin, "\n")
	s.calls = append(s.calls, fmt.Sprintf("%s %q |stdin: %s", name, args, line))
	if s.noSudo && name == "sudo" {
		return sshx.Result{}, exec.ErrNotFound
	}
	joined := strings.Join(args, " ")
	switch {
	case joined == "-n true":
		if !s.passwordless {
			return sshx.Result{ExitCode: 1, Stderr: "sudo: a password is required"}, nil
		}
	case strings.HasPrefix(joined, "-S "):
		if line != s.password {
			return sshx.Result{ExitCode: 1, Stderr: "Sorry, try again.\nsudo: 1 incorrect password attempt"}, nil
		}
		return sshx.Result{Stdout: "0\n"}, nil // what `id -u` says for root
	}
	return sshx.Result{}, nil
}

func TestLocalSudoLadder(t *testing.T) {
	ctx := context.Background()
	newLadder := func(ss *scriptedSudo) *localExec {
		return &localExec{run: ss.run}
	}

	t.Run("root runs the command itself", func(t *testing.T) {
		ss := &scriptedSudo{}
		lx := newLadder(ss)
		lx.root = true
		res, err := lx.RunSudo(ctx, "id -u", "")
		if err != nil || !res.OK() {
			t.Fatalf("%v %+v", err, res)
		}
		if len(ss.calls) != 1 || ss.calls[0] != `bash ["-lc" "id -u"] |stdin: ` {
			t.Errorf("as root: %v", ss.calls)
		}
	})

	t.Run("passwordless sudo is asked once", func(t *testing.T) {
		ss := &scriptedSudo{passwordless: true}
		lx := newLadder(ss)
		for i := 0; i < 2; i++ {
			if _, err := lx.RunSudo(ctx, "id -u", ""); err != nil {
				t.Fatal(err)
			}
		}
		want := []string{
			`sudo ["-n" "true"] |stdin: `,
			`sudo ["-n" "--" "bash" "-lc" "id -u"] |stdin: `,
			`sudo ["-n" "--" "bash" "-lc" "id -u"] |stdin: `,
		}
		if strings.Join(ss.calls, "\n") != strings.Join(want, "\n") {
			t.Errorf("calls = %q", ss.calls)
		}
	})

	t.Run("a password is needed and none was given", func(t *testing.T) {
		lx := newLadder(&scriptedSudo{})
		_, err := lx.RunSudo(ctx, "id -u", "")
		if !errors.Is(err, sshx.ErrSudoPasswordRequired) {
			t.Fatalf("want ErrSudoPasswordRequired, got %v", err)
		}
		for _, want := range []string{"本机", "root", "sudo 密码"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error does not say what to do; lacks %q: %s", want, err)
			}
		}
	})

	t.Run("the password travels on stdin only", func(t *testing.T) {
		ss := &scriptedSudo{password: "s3cret-pass"}
		lx := newLadder(ss)
		if _, err := lx.RunSudo(ctx, "id -u && echo done", "s3cret-pass"); err != nil {
			t.Fatal(err)
		}
		if len(ss.calls) != 2 || !strings.HasPrefix(ss.calls[0], `sudo ["-n" "true"]`) {
			t.Fatalf("calls = %q", ss.calls)
		}
		// The command gets no stdin of its own, and the password is in none of its arguments.
		want := `sudo ["-S" "-p" "" "--" "bash" "-c" "exec bash -lc 'id -u && echo done' </dev/null"] |stdin: s3cret-pass`
		if got := ss.calls[1]; got != want {
			t.Errorf("password run:\n %s\nwant\n %s", got, want)
		}
		for _, call := range ss.calls {
			if strings.Contains(strings.TrimSuffix(call, "|stdin: s3cret-pass"), "s3cret-pass") {
				t.Errorf("the password is in the arguments of a command: %s", call)
			}
		}
	})

	t.Run("no sudo on this machine", func(t *testing.T) {
		// Nothing can raise the privileges of this user: that is the same condition as
		// "a password is needed", so the probe still falls back to what the user may see.
		lx := newLadder(&scriptedSudo{noSudo: true})
		if _, err := lx.RunSudo(ctx, "id -u", ""); !errors.Is(err, sshx.ErrSudoPasswordRequired) {
			t.Errorf("without sudo: %v", err)
		}
	})

	t.Run("a wrong password is refused", func(t *testing.T) {
		lx := newLadder(&scriptedSudo{password: "right"})
		_, err := lx.RunSudo(ctx, "id -u", "wrong")
		if !errors.Is(err, sshx.ErrSudoDenied) || !strings.Contains(err.Error(), "本机 sudo 密码错误") {
			t.Errorf("want ErrSudoDenied in so many words, got %v", err)
		}
	})
}

// TestLocalSudoOnThisMachine runs the real ladder once, without a password: as
// root it runs directly, with passwordless sudo it goes through sudo, and
// otherwise it says that a password is needed. sudo is never asked for one.
func TestLocalSudoOnThisMachine(t *testing.T) {
	needsLocalShell(t)
	res, err := NewLocalExec("").RunSudo(context.Background(), "id -u", "")
	if err == nil {
		if strings.TrimSpace(res.Stdout) != "0" {
			t.Errorf("the command did not run as root: %+v", res)
		}
		return
	}
	if !errors.Is(err, sshx.ErrSudoPasswordRequired) || !strings.Contains(err.Error(), "本机") {
		t.Errorf("want the password-required condition in a message about this machine, got %v", err)
	}
}

func TestLocalFiles(t *testing.T) {
	needsLocalShell(t)
	lx := NewLocalExec("")
	ctx := context.Background()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "opt", "x", "frps.toml")

	// Written as the running user: the parent is created, the mode is the one asked for.
	if err := lx.WriteFile(ctx, cfg, []byte("bindPort = 7000\n"), 0o600, false, ""); err != nil {
		t.Fatal(err)
	}
	if mode := fileMode(t, cfg); mode != 0o600 {
		t.Errorf("config mode = %o, want 600", mode)
	}
	if content, err := lx.ReadFile(ctx, cfg, false, ""); err != nil || content != "bindPort = 7000\n" {
		t.Errorf("read back %q, %v", content, err)
	}
	if err := lx.WriteFile(ctx, cfg, []byte("bindPort = 7001\n"), 0o644, false, ""); err != nil {
		t.Fatal(err)
	}
	if mode := fileMode(t, cfg); mode != 0o644 {
		t.Errorf("a rewritten file keeps the mode asked for: %o", mode)
	}
	bin := filepath.Join(dir, "tmp", "frps")
	if err := lx.Upload(ctx, strings.NewReader("#!/bin/sh\nexit 0\n"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if mode := fileMode(t, bin); mode != 0o755 {
		t.Errorf("binary mode = %o, want 755", mode)
	}
	if _, err := lx.ReadFile(ctx, filepath.Join(dir, "missing"), false, ""); err == nil {
		t.Errorf("a missing file read as present")
	}
	if err := lx.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// A file written with sudo goes through a temp file and `install` as root: the
// temp file holds exactly the content when install runs, and is gone afterwards.
func TestLocalWriteFileAsRoot(t *testing.T) {
	cfg := filepath.Join("/etc", "frpdeck", "frps.toml")
	var temp string
	var atInstall []byte
	lx := &localExec{run: func(ctx context.Context, stdin string, name string, args ...string) (sshx.Result, error) {
		if strings.HasPrefix(strings.Join(args, " "), "-n -- ") {
			cmd := args[len(args)-1]
			start, end := strings.Index(cmd, "install -m 0600 '"), strings.Index(cmd, "' "+sq(cfg))
			if start < 0 || end < start {
				return sshx.Result{ExitCode: 1, Stderr: "unexpected command: " + cmd}, nil
			}
			temp = cmd[start+len("install -m 0600 '") : end]
			atInstall, _ = os.ReadFile(temp)
			if len(atInstall) == 0 {
				return sshx.Result{ExitCode: 1, Stderr: "nothing to install"}, nil
			}
		}
		return sshx.Result{}, nil
	}}
	if err := lx.WriteFile(context.Background(), cfg, []byte("token = \"x\"\n"), 0o600, true, ""); err != nil {
		t.Fatal(err)
	}
	if string(atInstall) != "token = \"x\"\n" {
		t.Errorf("the temp file held %q when install ran", atInstall)
	}
	if !strings.HasSuffix(filepath.Base(temp), "-frps.toml") || filepath.Dir(temp) != os.TempDir() {
		t.Errorf("temp file = %q", temp)
	}
	if _, err := os.Stat(temp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temp file %s was left behind: %v", temp, err)
	}
}

func TestLocalFacts(t *testing.T) {
	needsLocalShell(t)
	parts, err := LocalFacts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if goos, _ := frp.DetectRemotePlatform(parts[0], parts[1]); goos != runtime.GOOS {
		t.Errorf("platform = %s/%s, want %s", parts[0], parts[1], runtime.GOOS)
	}
	if user := parts[2]; user == "" || user == "root" && os.Geteuid() != 0 {
		t.Errorf("user = %q", user)
	}
}

func TestLocalRequestDefaults(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := ServerRequest{Local: true, Host: "  "}
	r.applyDefaults(st)
	if r.Host != LocalHost || r.Name != "local" || r.SSHUser != "root" || r.SSHPort != 22 {
		t.Errorf("a local deploy without an address: host %q name %q", r.Host, r.Name)
	}
	// An address given for a local deploy is the one clients and the dashboard link use.
	r = ServerRequest{Local: true, Host: "192.0.2.10"}
	r.applyDefaults(st)
	if r.Host != "192.0.2.10" || r.Name != "192.0.2.10" {
		t.Errorf("host %q name %q", r.Host, r.Name)
	}
	// A remote deploy still needs an address.
	r = ServerRequest{Host: "10.0.0.5"}
	r.applyDefaults(st)
	if r.Host != "10.0.0.5" || r.Name != "10.0.0.5" {
		t.Errorf("host %q name %q", r.Host, r.Name)
	}
}
