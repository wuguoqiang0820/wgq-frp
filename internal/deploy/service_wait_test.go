package deploy

import (
	"context"
	"errors"
	"testing"
	"time"

	"frpdeck/internal/sshx"
)

// A target whose frps starts listening a few checks after its service was
// restarted: systemd calls a simple service active as soon as the process is
// forked, and frps opens its ports a moment later.
type slowFrps struct {
	silent int // checks that still find no listener
	seen   int // checks made so far
	fail   error
}

func (s *slowFrps) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	s.seen++
	if s.fail != nil {
		return sshx.Result{}, s.fail
	}
	if s.seen <= s.silent {
		return sshx.Result{}, nil
	}
	return sshx.Result{Stdout: "7000\n7500\n"}, nil
}

func (s *slowFrps) RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error) {
	return sshx.Result{}, errors.New("not expected")
}

// A restart answers "active" before frps binds its ports. The next thing to
// look at the node must not find it offline, so a start waits for the ports.
func TestAStartWaitsUntilFrpsListensAgain(t *testing.T) {
	target := &slowFrps{silent: 2}
	closed := waitServiceListening(context.Background(), target, []int{7000, 7500})
	if len(closed) != 0 {
		t.Fatalf("ports reported as not listening: %v", closed)
	}
	if target.seen < 3 {
		t.Fatalf("gave up after %d checks, before frps could come up", target.seen)
	}
}

// Waiting has an end: an frps that does not come up is reported by the ports
// that stayed closed, not by a command that never returns.
func TestAStartThatNeverListensIsReportedByItsClosedPorts(t *testing.T) {
	saved := serviceReadyTimeout
	serviceReadyTimeout = 300 * time.Millisecond
	defer func() { serviceReadyTimeout = saved }()

	started := time.Now()
	target := &slowFrps{silent: 1 << 30}
	closed := waitServiceListening(context.Background(), target, []int{7000})
	if len(closed) != 1 || closed[0] != 7000 {
		t.Fatalf("closed = %v, want [7000]", closed)
	}
	if took := time.Since(started); took < 300*time.Millisecond || took > 5*time.Second {
		t.Fatalf("waited %s", took)
	}
}

// Where the ports cannot be read there is nothing to wait on, and nothing to
// report either.
func TestNothingToWaitForWhereThePortsCannotBeRead(t *testing.T) {
	target := &slowFrps{fail: errors.New("session closed")}
	if closed := waitServiceListening(context.Background(), target, []int{7000}); closed != nil {
		t.Fatalf("closed = %v, want none", closed)
	}
	if target.seen != 1 {
		t.Fatalf("kept asking a target that cannot answer: %d checks", target.seen)
	}
	if closed := waitServiceListening(context.Background(), target, nil); closed != nil || target.seen != 1 {
		t.Fatalf("no ports to wait for must not ask the target: closed=%v checks=%d", closed, target.seen)
	}
}

// What systemd says of a service is read for an operator: running, or quit
// since it was started. A service that keeps crashing reads "active" for an
// instant between two restarts, so the restarts and the result count too.
func TestServiceStateIsReadFromWhatSystemdSays(t *testing.T) {
	cases := []struct {
		out, state string
		quit       bool
	}{
		{"ActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n", "active(running)", false},
		{"ActiveState=activating\nSubState=auto-restart\nResult=exit-code\nNRestarts=3\n", "activating(auto-restart)", true},
		{"ActiveState=active\nSubState=running\nResult=success\nNRestarts=4\n", "active(running)", true},
		{"ActiveState=active\nSubState=running\nResult=exit-code\nNRestarts=0\n", "active(running)", true},
		{"ActiveState=failed\nSubState=failed\nResult=exit-code\nNRestarts=0\n", "failed", true},
		{"ActiveState=inactive\nSubState=dead\nResult=success\n", "inactive(dead)", true},
		{"ActiveState=activating\nSubState=start\n", "activating(start)", false},
		{"", "未知", false},
	}
	for _, c := range cases {
		s := parseServiceState(c.out)
		if s.word() != c.state || s.quit() != c.quit {
			t.Errorf("parseServiceState(%q) = %q, %v; want %q, %v", c.out, s.word(), s.quit(), c.state, c.quit)
		}
	}
}
