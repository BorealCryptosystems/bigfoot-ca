//go:build linux

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenRegularRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocked.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if file, err := OpenRegularReadOnly(path); err == nil {
		file.Close()
		t.Fatal("FIFO accepted as regular input")
	}
	link := filepath.Join(filepath.Dir(path), "fifo-link")
	if err := syscall.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if file, err := OpenRegularReadOnly(link); err == nil {
		file.Close()
		t.Fatal("symlink to FIFO accepted")
	}
}
