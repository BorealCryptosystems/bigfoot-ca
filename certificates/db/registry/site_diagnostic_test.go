// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSitePublicationDiagnostic(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "private-stage")
	path := filepath.Join(dir, "private-site")
	// A missing source exercises a genuine failed rename on both platforms.
	// Operators get the operation and numeric code, never the source or target.
	err := installSite(stage, path)
	if !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), "staging rename") || !strings.Contains(err.Error(), "system code") ||
		strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "private-") || errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing or unsafe initialization diagnostic")
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created target after refusal")
	}
	cause := errors.New("private provider details")
	for _, failure := range []error{cause, &os.PathError{Op: "private operation", Path: dir, Err: syscall.EACCES}} {
		err = uncertainSite("initial transaction", failure)
		if !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), "initial transaction") ||
			strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), dir) || errors.Is(err, failure) {
			t.Fatal("provider diagnostic disclosed or classification lost")
		}
	}
	must(t, os.Mkdir(stage, 0700))
	must(t, installSite(stage, path))
	info, err := os.Stat(path)
	must(t, err)
	if !info.IsDir() {
		t.Fatal("target missing after successful installation")
	}
}
