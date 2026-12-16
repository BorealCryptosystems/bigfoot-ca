//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openEncryptedKEMKey checks the opened inode before permissions or contents
// change. O_NONBLOCK prevents a substituted FIFO from blocking the CLI.
func openEncryptedKEMKey(path string) (*os.File, error) {
	flags := unix.O_WRONLY | unix.O_CREAT | unix.O_NOFOLLOW |
		unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_EXCL
	fd, err := unix.Open(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errors.New("encrypted ML-KEM key path is not a regular file")
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
