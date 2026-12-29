// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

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

// CheckExisting prevents native open from creating a missing store. Unlike
// Check, it permits native recovery of an existing journal; it does not parse
// or repair the manifest. Identity and role checks still belong to the caller
// after open and before use. The operator must control the directory tree.
func CheckExisting(dir, valueDir string) error {
	for _, path := range []string{dir, valueDir} {
		info, err := os.Lstat(path)
		if err != nil {
			return errors.Join(database.ErrInvalidStoreLayout, err)
		}
		if !info.IsDir() {
			return database.ErrInvalidStoreLayout
		}
	}
	manifest, err := os.Lstat(filepath.Join(dir, "MANIFEST"))
	if err != nil {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	if !manifest.Mode().IsRegular() || manifest.Size() < 8 {
		return database.ErrInvalidStoreLayout
	}
	return requireValueLog(valueDir)
}

func requireValueLog(dir string) (result error) {
	directory, err := os.Open(dir)
	if err != nil {
		return errors.Join(database.ErrInvalidStoreLayout, err)
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	found := false
	count := 0
	for {
		entries, readErr := directory.ReadDir(128)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return errors.Join(database.ErrInvalidStoreLayout, readErr)
		}
		for _, entry := range entries {
			count++
			if count > 1<<20 || !entry.Type().IsRegular() {
				return database.ErrInvalidStoreLayout
			}
			name := entry.Name()
			if strings.HasSuffix(name, ".vlog") {
				var id uint32
				if _, err := fmt.Sscanf(name, "%d.vlog", &id); err != nil || fmt.Sprintf("%06d.vlog", id) != name {
					return database.ErrInvalidStoreLayout
				}
				found = true
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if !found {
		return database.ErrInvalidStoreLayout
	}
	return nil
}
