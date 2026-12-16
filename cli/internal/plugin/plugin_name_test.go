// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package plugin

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLookPathUsesBigfootBinaryName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	name := "bigfoot-m06-name-test-plugin"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := LookPath("m06-name-test")
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("plugin path = %q, want %q", got, path)
	}
}

func TestLookPathDoesNotFallBackToStepBinaryName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	name := "step-m06-legacy-test-plugin"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := LookPath("m06-legacy-test"); err == nil {
		t.Fatal("legacy plugin name was accepted")
	}
}
