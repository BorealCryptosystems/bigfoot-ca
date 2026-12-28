// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRestoreInstallationContention(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		name := "transient-child-lock"
		if persistent {
			name = "persistent-directory-lock"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			staging, target := filepath.Join(root, "staging"), filepath.Join(root, "target")
			must(t, makeSite(staging))
			must(t, makeSite(target))
			source := filepath.Join(staging, dataDir)
			must(t, makeSite(source))
			db, err := openDB(source, Bolt, true, false)
			must(t, err)
			err = db.update(func(tx transaction) error {
				return tx.set([]byte("public-fixture"), []byte("durable bytes"))
			})
			closeErr := db.close()
			must(t, err)
			must(t, closeErr)
			file := filepath.Join(source, "ledger.db")
			before, err := os.ReadFile(file)
			must(t, err)
			path := file
			if persistent {
				path = source
			}
			handle := holdStagingPath(t, path, persistent)
			if persistent {
				err = installPart(staging, target, dataDir)
				must(t, windows.CloseHandle(handle))
				if !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), "staging rename (system code 32)") || strings.Contains(err.Error(), root) {
					t.Fatalf("lost restore installation diagnostic: %v", err)
				}
				if _, statErr := os.Lstat(filepath.Join(target, dataDir)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("refused installation exposed destination")
				}
				after, readErr := os.ReadFile(file)
				must(t, readErr)
				if !bytes.Equal(before, after) {
					t.Fatal("refused installation altered source")
				}
				return
			}
			released := make(chan error, 1)
			time.AfterFunc(50*time.Millisecond, func() { released <- windows.CloseHandle(handle) })
			err = installPart(staging, target, dataDir)
			must(t, <-released)
			must(t, err)
			after, err := os.ReadFile(filepath.Join(target, dataDir, "ledger.db"))
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("installation changed closed store bytes")
			}
			if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("installed source still present")
			}
		})
	}
}

func TestWindowsRestoreSingleFileContention(t *testing.T) {
	root := t.TempDir()
	staging, target := filepath.Join(root, "staging"), filepath.Join(root, "target")
	must(t, makeSite(staging))
	must(t, makeSite(target))
	ancillaryFixture(t, staging, Bolt)
	source := filepath.Join(staging, backupAux)
	before, err := os.ReadFile(source)
	must(t, err)
	move, err := planStageMove(source, filepath.Join(target, backupAux))
	must(t, err)
	handle := holdStagingPath(t, source, false)
	// Verify the real Windows refusal before testing its bounded retry.
	first := windows.MoveFileEx(move.from, move.to, 0)
	if !errors.Is(first, windows.ERROR_SHARING_VIOLATION) {
		must(t, windows.CloseHandle(handle))
		t.Fatalf("fixture did not prevent the file move: %v", first)
	}
	released := make(chan error, 1)
	time.AfterFunc(50*time.Millisecond, func() { released <- windows.CloseHandle(handle) })
	err = installPart(staging, target, backupAux)
	must(t, <-released)
	must(t, err)
	after, err := os.ReadFile(filepath.Join(target, backupAux))
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("installation changed the auxiliary store")
	}
	verifyAncillaryValue(t, target, Bolt)
	if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("installed source still present")
	}
	// A replacement at the same pathname is not the staged file whose
	// identity was pinned, even when its bytes happen to be identical.
	must(t, os.WriteFile(source, before, 0600))
	next, err := planStageMove(source, filepath.Join(target, "other"))
	must(t, err)
	must(t, os.Rename(source, source+".preserved"))
	must(t, os.WriteFile(source, before, 0600))
	if err := next.run(); !errors.Is(err, ErrConflict) {
		t.Fatal("substituted file accepted")
	}
	if _, err := os.Lstat(next.target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused replacement exposed a destination")
	}
}
