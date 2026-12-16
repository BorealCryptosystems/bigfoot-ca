//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenEncryptedKEMKeyRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pipe")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openEncryptedKEMKey(path, true)
	if err == nil {
		_ = file.Close()
		t.Fatal("--force accepted a FIFO as a key file")
	}
}
