// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package badgerlayout validates the existing on-disk layout before inspection.
// The native manifest decoder remains in the corresponding Badger driver.
package badgerlayout

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/smallstep/nosql/database"
)

// Check refuses missing value logs, absent or orphan tables, special files,
// malformed manifests and oversized manifest input before opening the store.
// A successful check is not an identity or authorization check.
func Check(dir string, manifestTables func(*os.File) ([]uint64, int64, error)) (result error) {
	directory, err := os.Open(dir)
	if err != nil {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	tables := make(map[string]bool)
	logs := false
	for {
		entries, err := directory.ReadDir(128)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.Join(database.ErrInvalidStoreLayout, err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				return database.ErrInvalidStoreLayout
			}
			name := entry.Name()
			if strings.HasSuffix(name, ".sst") {
				if len(tables) >= 1<<20 {
					return database.ErrInvalidStoreLayout
				}
				tables[name] = true
			}
			if strings.HasSuffix(name, ".vlog") {
				var id uint32
				if _, err := fmt.Sscanf(name, "%d.vlog", &id); err != nil || fmt.Sprintf("%06d.vlog", id) != name {
					return database.ErrInvalidStoreLayout
				}
				logs = true
			}
		}
	}
	if !logs {
		return database.ErrInvalidStoreLayout
	}
	manifest, err := os.Open(filepath.Join(dir, "MANIFEST"))
	if err != nil {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	defer func() { result = errors.Join(result, manifest.Close()) }()
	info, err := manifest.Stat()
	if err != nil {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	if info.Size() < 8 || info.Size() > 64<<20 {
		return database.ErrInvalidStoreLayout
	}
	ids, end, err := manifestTables(manifest)
	if err != nil || end != info.Size() {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	for _, id := range ids {
		name := fmt.Sprintf("%06d.sst", id)
		if !tables[name] {
			return database.ErrInvalidStoreLayout
		}
		delete(tables, name)
	}
	if len(tables) != 0 {
		return database.ErrInvalidStoreLayout
	}
	return nil
}
