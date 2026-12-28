// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package closedcopy

import (
	"golang.org/x/sys/windows"
	"math"
	"os"
)

func sharedLock(f *os.File, dir bool) error {
	if dir {
		// Badger on Windows uses an exclusive delete-on-close LOCK file.
		// fileNames refuses it and the directory timestamp is rechecked.
		return nil
	}
	// bbolt locks the 64-bit offset immediately preceding zero on Windows.
	offset := windows.Overlapped{Offset: math.MaxUint32, OffsetHigh: math.MaxUint32}
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
}
