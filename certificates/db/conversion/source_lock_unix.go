// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conversion

import (
	"golang.org/x/sys/unix"
	"os"
)

// bbolt locks the database file, Badger locks its containing directory.
func sourceSharedLock(f *os.File, _ bool) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
}
