// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Windows can deny a staged file or directory rename while a scanner or a
// closing database has it open. The site owner lock spans installation.
// Only an explicitly refused move may be retried, never database creation,
// a transaction, a signature or a move whose outcome cannot be established.
type stageMove struct {
	source, target string
	from, to       *uint16
	original       os.FileInfo
}

func stageIdentity(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || (!info.IsDir() && !info.Mode().IsRegular()) || attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !protected(path, info) {
		return nil, ErrStore
	}
	// Stat on the open handle captures the file ID now. A name-only FileInfo
	// may defer that lookup until after a conflicting change.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	pinned, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil {
		return nil, statErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if pinned.Mode().Type() != info.Mode().Type() || !os.SameFile(info, pinned) {
		return nil, ErrStore
	}
	return pinned, nil
}

func planStageMove(source, target string) (stageMove, error) {
	var m stageMove
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return m, err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return m, err
	}
	original, err := stageIdentity(source)
	if err != nil {
		return m, err
	}
	return stageMove{
		source: source, target: target, from: from, to: to, original: original,
	}, nil
}

func (m stageMove) intact() bool {
	if _, err := os.Lstat(m.target); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	current, err := stageIdentity(m.source)
	return err == nil && os.SameFile(m.original, current)
}

func moveSite(stage, path string) error {
	m, err := planStageMove(stage, path)
	if err != nil {
		return err
	}
	return m.run()
}

func (m stageMove) run() error {
	// Use the same bounded window as the Go toolchain for Windows file
	// contention. Cap the backoff at the local store lock polling interval.
	const window = 2 * time.Second
	const maxDelay = 50 * time.Millisecond
	end := time.Now().Add(window)
	delay := time.Millisecond
	var first error
	for {
		if !m.intact() {
			if first != nil {
				return first
			}
			return ErrConflict
		}
		if first != nil && !time.Now().Before(end) {
			return first
		}
		// No replacement, delayed reboot action or cross-volume copying.
		err := windows.MoveFileEx(m.from, m.to, 0)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		if first == nil {
			first = err
		}
		if time.Until(end) <= delay {
			return first
		}
		time.Sleep(delay)
		delay = min(delay*2, maxDelay)
	}
}
