// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func holdStagingPath(t *testing.T, path string, dir bool) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	must(t, err)
	flags := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if dir {
		flags = windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
	must(t, err)
	return h
}

func TestWindowsStagingContention(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "incoming")
	target := filepath.Join(dir, "live")
	must(t, makeSite(stage))
	child := filepath.Join(stage, "ledger.db")
	must(t, os.WriteFile(child, []byte("public fixture"), 0600))
	move, err := planStageMove(stage, target)
	must(t, err)
	// Holding the directory prevents a move throughout the bounded window.
	h := holdStagingPath(t, stage, true)
	err = installSite(stage, target)
	must(t, windows.CloseHandle(h))
	if !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), "staging rename (system code 32)") || strings.Contains(err.Error(), dir) || !move.intact() {
		t.Fatal("persistent sharing violation was not preserved")
	}

	// A child opened without delete sharing elicits access denied rather
	// than a sharing violation. Prove the refusal on this exact directory.
	h = holdStagingPath(t, child, false)
	first := windows.MoveFileEx(move.from, move.to, 0)
	if !errors.Is(first, windows.ERROR_ACCESS_DENIED) {
		must(t, windows.CloseHandle(h))
		t.Fatal("child did not prevent directory installation")
	}
	released := make(chan error, 1)
	time.AfterFunc(50*time.Millisecond, func() { released <- windows.CloseHandle(h) })
	err = installSite(stage, target)
	must(t, <-released)
	must(t, err)
	installed, err := stageIdentity(target)
	must(t, err)
	if !os.SameFile(installed, move.original) {
		t.Fatal("different directory installed")
	}
	content, err := os.ReadFile(filepath.Join(target, "ledger.db"))
	must(t, err)
	if string(content) != "public fixture" {
		t.Fatal("lost staged contents")
	}

	// No replacement of an existing target, including an empty directory.
	must(t, makeSite(stage))
	if err := installSite(stage, target); !errors.Is(err, ErrUncertain) {
		t.Fatal("occupied destination accepted")
	}
	existing, err := stageIdentity(target)
	must(t, err)
	if !os.SameFile(existing, installed) {
		t.Fatal("overwrote occupied destination")
	}
	other := filepath.Join(dir, "other")
	next, err := planStageMove(stage, other)
	must(t, err)
	must(t, os.Rename(stage, filepath.Join(dir, "previous")))
	must(t, makeSite(stage))
	if err := next.run(); !errors.Is(err, ErrConflict) {
		t.Fatal("substituted directory accepted")
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected target")
	}
}
