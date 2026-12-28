// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

// ClosedFileEncoding selects an explicit physical inventory framing. It does
// not change the native database files.
type ClosedFileEncoding uint8

const (
	// ClosedFileLength64 writes uint64 name length, name, uint64 size, contents.
	ClosedFileLength64 ClosedFileEncoding = iota
	// ClosedFileSchemaV1 writes byte 1, uint32 name length, name, uint32 8,
	// uint64 size, contents. Headers are bounded to 1024 bytes.
	ClosedFileSchemaV1
)

// ClosedFileLimits bounds a physical inventory or private copy. SingleFileName
// is the logical name used in the framed stream for a single-file driver.
// It must be a nonempty basename. Directory drivers use their native names.
type ClosedFileLimits struct {
	MaxFiles       int
	MaxBytes       int64
	SingleFileName string
	Encoding       ClosedFileEncoding
}
