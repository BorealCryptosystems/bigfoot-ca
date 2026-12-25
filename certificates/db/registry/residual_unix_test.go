// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package registry

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResidualSymlink(t *testing.T) {
	f := begin(t, Bolt)
	must(t, os.Symlink(intentFile, filepath.Join(f.dir, ".registry-42")))
	if _, err := Resume(f.dir, f.c.Site, f.csr, f.prove); err != ErrStore {
		t.Fatal("symlink accepted", err)
	}
}
