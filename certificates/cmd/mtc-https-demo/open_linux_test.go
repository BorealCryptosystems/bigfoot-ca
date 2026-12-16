// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxInputFilesRefuseFIFOAndSymlink(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "blocked")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(fifo, 16); err == nil {
		t.Fatal("FIFO was accepted")
	}
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(link, 16); err == nil {
		t.Fatal("symlink was accepted")
	}
	if err := os.Chmod(regular, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegular(regular, 16, true); err == nil {
		t.Fatal("group-readable private key was accepted")
	}
}
