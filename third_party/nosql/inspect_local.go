//go:build !wasm

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/smallstep/nosql/database"
)

// InspectLocalStore checks the existing primary location before or after native
// open, returning its file identity metadata without opening the database.
// The primary path follows controlled symlinks. Required internal manifest and
// separate value directory do not follow symlinks. A nonempty regular file or
// manifest is necessary; this check does not validate native contents, bind an
// opened database handle, acquire ownership, or authorize PKI operations.
// For single-file stores valueDir is ignored, matching their Open contract;
// LocalStorePaths instead rejects it when describing an exact topology.
func InspectLocalStore(driver, dataSource, valueDir string) (os.FileInfo, error) {
	name, err := CanonicalLocalDriver(driver)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(dataSource)
	if err != nil {
		return nil, errors.Join(database.ErrInvalidStoreLayout, err)
	}
	if name == BBoltDriver {
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, database.ErrInvalidStoreLayout
		}
		return info, nil
	}
	if !info.IsDir() {
		return nil, database.ErrInvalidStoreLayout
	}
	manifest, err := os.Lstat(filepath.Join(dataSource, "MANIFEST"))
	if err != nil {
		return nil, errors.Join(database.ErrInvalidStoreLayout, err)
	}
	if !manifest.Mode().IsRegular() || manifest.Size() == 0 {
		return nil, database.ErrInvalidStoreLayout
	}
	if valueDir != "" {
		values, err := os.Lstat(valueDir)
		if err != nil {
			return nil, errors.Join(database.ErrInvalidStoreLayout, err)
		}
		if !values.IsDir() {
			return nil, database.ErrInvalidStoreLayout
		}
	}
	return info, nil
}
