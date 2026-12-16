//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"golang.org/x/sys/unix"
	"os"
)

func openRegularNonblocking(path string) (*os.File, error) {
	fd, err := unix.Open(path,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
