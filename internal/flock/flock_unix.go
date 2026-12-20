//go:build !windows

package flock

import (
	"os"
	"syscall"
)

// Lock acquires an advisory file lock on f (exclusive or shared).
func Lock(f *os.File, exclusive bool) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	return syscall.Flock(int(f.Fd()), how)
}

// Unlock releases an advisory file lock on f.
func Unlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// OpenAndLock opens path and acquires an advisory lock, returning an unlock
// callback that releases the lock and closes the file.
func OpenAndLock(path string, exclusive bool) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := Lock(f, exclusive); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = Unlock(f)
		_ = f.Close()
	}, nil
}
