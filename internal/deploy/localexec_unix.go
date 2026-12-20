//go:build !windows

package deploy

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"syscall"

	"frpdeck/internal/sshx"
)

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
