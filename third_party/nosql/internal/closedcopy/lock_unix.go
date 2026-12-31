// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package closedcopy

import (
	"golang.org/x/sys/unix"
	"os"
)

// bbolt locks the database file, Badger locks its containing directory.
func sharedLock(f *os.File, _ bool) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
}
