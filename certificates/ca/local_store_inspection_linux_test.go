// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

// Observe real open file descriptors while a second open waits for the local
// driver's ownership lock. This synchronizes the filesystem change after the
// first inspection, without replacing either the driver or the inspected path.
func localOpenFileCount(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		name, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // Descriptors may close while procfs is being enumerated.
		}
		if err != nil {
			t.Fatal(err)
		}
		if name == path {
			count++
		}
	}
	return count
}

func TestLocalStoreSecondInspectionDiagnostic(t *testing.T) {
	cfg := newLocalConfig(t, "bbolt").DB
	held, err := db.OpenForRole(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if held != nil {
			if err := held.Shutdown(); err != nil {
				t.Error(err)
			}
		}
	})
	initial := localOpenFileCount(t, cfg.DataSource)
	if initial != 1 {
		t.Fatalf("expected one real store descriptor, got %d", initial)
	}
	type openResult struct {
		accepted bool
		err      error
	}
	done := make(chan openResult, 1)
	go func() {
		opened, err := openRoleStore(cfg, false)
		result := openResult{accepted: opened != nil, err: err}
		if opened != nil {
			result.err = errors.Join(result.err, opened.Shutdown())
		}
		done <- result
	}()
	// The driver's existing finite lock timeout also bounds this wait.
	for localOpenFileCount(t, cfg.DataSource) == initial {
		select {
		case result := <-done:
			t.Fatalf("open ended before the filesystem interference: %v", result.err)
		case <-time.After(time.Millisecond):
		}
	}
	preserved := cfg.DataSource + ".preserved"
	if err := os.Rename(cfg.DataSource, preserved); err != nil {
		t.Fatal(err)
	}
	if err := held.Shutdown(); err != nil {
		t.Fatal(err)
	}
	held = nil
	result := <-done
	if result.accepted || !errors.Is(result.err, os.ErrNotExist) ||
		!errors.Is(result.err, database.ErrInvalidStoreLayout) ||
		!strings.Contains(result.err.Error(), "local authority store changed during open") {
		t.Fatalf("second inspection lost its cause or accepted the store: %v", result.err)
	}
	if count := localOpenFileCount(t, preserved); count != 0 {
		t.Fatalf("refused open leaked %d file descriptors", count)
	}
	if _, err := os.Lstat(cfg.DataSource); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused open recreated the missing store")
	}
	copy := *cfg
	copy.DataSource = preserved
	reopened, err := openRoleStore(&copy, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Shutdown(); err != nil {
		t.Fatal(err)
	}
}
