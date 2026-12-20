//go:build !windows

package deploy

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"syscall"
)

// processAlive reports whether pid still runs. A process the test never waits for
// stays a zombie after it dies, and a zombie answers a signal probe.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	return err != nil || !regexp.MustCompile(`(?m)^State:\s+Z`).Match(st)
}
