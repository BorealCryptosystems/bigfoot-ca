// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

// ClosedFileLimits bounds a physical inventory or private copy. SingleFileName
// is the logical name used in the framed stream for a single-file driver.
// It must be a nonempty basename. Directory drivers use their native names.
type ClosedFileLimits struct {
	MaxFiles       int
	MaxBytes       int64
	SingleFileName string
}
