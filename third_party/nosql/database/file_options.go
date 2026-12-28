// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"errors"
	"os"
	"time"
)

// FileOptions configures a file-backed driver's existing open operation.
// Drivers without this capability must refuse these options. OpenFile permits
// the caller to validate the actual opened file's identity and permissions;
// no native database handle is exposed. The returned file belongs to the driver.
// LockTimeout is the file-lock wait, not the duration of a transaction.
type FileOptions struct {
	ReadOnly     bool
	ExistingOnly bool
	LockTimeout  time.Duration
	OpenFile     func(string, int, os.FileMode) (*os.File, error)
}

func WithFileOptions(file FileOptions) Option {
	return func(options *Options) error {
		if file.LockTimeout <= 0 {
			return errors.New("file lock timeout must be positive")
		}
		copy := file
		options.File = &copy
		return nil
	}
}
