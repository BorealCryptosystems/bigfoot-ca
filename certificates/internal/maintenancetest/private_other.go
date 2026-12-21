//go:build !windows

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancetest

import (
	"os"
	"testing"
)

func PrivateFile(*testing.T, string) {}
func PublicFile(*testing.T, string)  {}

func PrivateDirectory(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
}
