//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
)

// The site's exclusive owner lock spans inspection and subsequent open.
// Replay on a disposable copy first. An unverified original, even a
// well-formed store from another site, must never be opened for writing.
func inspectJournalCopy(path string, c Config, mode *bool) (result error) {
	dir := filepath.Dir(path)
	scratch := filepath.Join(dir, ".inspect-"+uuid.NewString())
	if makeSite(scratch) != nil {
		return ErrStore
	}
	owner, err := os.Open(scratch)
	if err != nil {
		return ErrStore
	}
	owned, statErr := owner.Stat()
	if closeErr := owner.Close(); statErr != nil || closeErr != nil {
		return ErrStore
	}
	same := func() bool {
		current, err := os.Lstat(scratch)
		return err == nil && current.IsDir() && os.SameFile(owned, current)
	}
	defer func() {
		if !same() || os.RemoveAll(scratch) != nil {
			result = ErrStore
		}
	}()
	check := func(p string) error {
		if !privateDir(p) {
			return ErrStore
		}
		return nil
	}
	paths := func() error {
		if !same() || !privateDir(scratch) || !privateDir(dir) || !privateDir(path) {
			return ErrStore
		}
		return nil
	}
	target := filepath.Join(scratch, dataDir)
	if _, err := nosql.CopyIdleLocalFiles(path, target, nosql.LocalCopyProtection{
		Directory: check, Paths: paths, File: func(f *os.File) bool {
			info, err := f.Stat()
			return err == nil && info.Mode().IsRegular() && protected(f.Name(), info)
		},
	}); err != nil {
		return ErrStore
	}
	db, err := openDB(target, c.Site.Engine, false, false)
	if err != nil {
		return ErrStore
	}
	return inspectAndClose(db, dir, c, mode)
}
