//go:build windows

package flock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock acquires a byte-range file lock on f (exclusive or shared) using LockFileEx.
func Lock(f *os.File, exclusive bool) error {
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	ol := new(windows.Overlapped)
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, ol)
}

// Unlock releases the byte-range file lock on f.
func Unlock(f *os.File) error {
	ol := new(windows.Overlapped)
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}

// OpenAndLock opens path and acquires a file lock, returning an unlock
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
