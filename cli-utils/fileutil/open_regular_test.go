// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestOpenRegularReadOnly(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "input")
	if err := os.WriteFile(path, []byte("public"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := OpenRegularReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRegularReadOnly(folder); err == nil {
		t.Fatal("directory accepted as regular input")
	}
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(folder, "input-link")
		if err := os.Symlink(path, link); err != nil {
			// Windows ERROR_PRIVILEGE_NOT_HELD (1314) means this host cannot
			// create the fixture; the Linux symlink assertion still runs.
			if runtime.GOOS == "windows" &&
				errors.Is(err, syscall.Errno(1314)) {
				t.Skipf("symlink privilege unavailable: %v", err)
			}
			if os.IsPermission(err) {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatal(err)
		}
		linked, err := OpenRegularReadOnly(link)
		if err != nil {
			t.Fatalf("regular symlink refused: %v", err)
		}
		if err := linked.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
