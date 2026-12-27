// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/smallstep/nosql/database"
)

// LocalStoreTarget describes a configured storage location. Directory means
// that the location owns its descendants. It is not a canonical path or an
// acquired resource; the caller enforces its separation and ownership policy.
type LocalStoreTarget struct {
	Path      string
	Directory bool
}

// CanonicalLocalDriver resolves aliases of compiled local drivers, without
// opening files. It refuses shared, unknown and omitted drivers. Equality of
// names describes the configured format, not store identity or compatibility
// of arbitrary on-disk bytes.
func CanonicalLocalDriver(driver string) (string, error) {
	scope, err := DriverScope(driver)
	if err != nil {
		return "", err
	}
	if scope != database.ExclusiveFileTransactions {
		return "", database.ErrOpNotSupported
	}
	switch strings.ToLower(driver) {
	case BBoltDriver:
		return BBoltDriver, nil
	case BadgerDriver, BadgerV1Driver:
		return BadgerV1Driver, nil
	case BadgerV2Driver:
		return BadgerV2Driver, nil
	default:
		return "", database.ErrOpNotSupported
	}
}

// LocalStorePaths describes the ordered primary and value locations without
// filesystem access. A local single-file driver refuses a separate valueDir.
// Directory drivers return two entries even if both use the primary path.
// Callers resolve paths and reject overlap according to their own policy.
func LocalStorePaths(driver, dataSource, valueDir string) ([]LocalStoreTarget, error) {
	name, err := CanonicalLocalDriver(driver)
	if err != nil {
		return nil, err
	}
	if dataSource == "" {
		return nil, errors.New("local store path is required")
	}
	if name == BBoltDriver {
		if valueDir != "" {
			return nil, errors.New("single-file store cannot set a value directory")
		}
		return []LocalStoreTarget{{Path: dataSource}}, nil
	}
	if valueDir == "" {
		valueDir = dataSource
	}
	return []LocalStoreTarget{
		{Path: dataSource, Directory: true},
		{Path: valueDir, Directory: true},
	}, nil
}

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
