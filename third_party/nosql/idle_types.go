// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/sha256"
	"os"
)

// LocalFileDigest binds the exact bytes of one regular file. Path is relative
// to the inventory root, or "." for a single-file store. The exported fields
// are also the stable JSON fields used by offline inventory consumers.
type LocalFileDigest struct {
	Path string
	Size int64
	Hash [sha256.Size]byte
}

// LocalCopyProtection supplies the trusted caller's platform permission and
// ancestor identity checks. All checks are required. Directory validates a
// newly created directory; File borrows an opened output descriptor solely
// to validate permissions (it must not close or mutate it). Paths verifies
// the source and destination ancestors before and after copying. No native
// database handle is passed to the caller.
type LocalCopyProtection struct {
	Directory func(string) error
	File      func(*os.File) bool
	Paths     func() error
}
