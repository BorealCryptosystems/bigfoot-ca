//go:build !wasm

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"errors"
	"os"
)

// OpenRegularReadOnly opens a local regular file without waiting for a FIFO
// on Unix. Symbolic links to regular files remain usable; special files are
// refused. The caller owns and must close the file and enforce its size limit.
func OpenRegularReadOnly(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		info, err = os.Stat(path)
		if err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	file, err := openRegularNonblocking(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		closeErr := file.Close()
		return nil, errors.Join(
			errors.New("input changed or is not a regular file"),
			err, closeErr,
		)
	}
	return file, nil
}
