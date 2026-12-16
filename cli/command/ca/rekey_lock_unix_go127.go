//go:build go1.27 && (aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

package ca

import (
	"errors"
	"os"
	"syscall"
)

// The advisory lock is released by the kernel when the process exits.
// The lock file remains so an interrupted run cannot leave an orphaned lock.
func lockRekeyPath(path string) (func() error, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return func() error {
		return errors.Join(syscall.Flock(int(file.Fd()), syscall.LOCK_UN), file.Close())
	}, nil
}
