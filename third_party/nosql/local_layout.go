// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"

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
	name, err := CanonicalDriver(driver)
	if err != nil {
		return "", err
	}
	scope, err := DriverScope(name)
	if err != nil {
		return "", err
	}
	if scope != database.ExclusiveFileTransactions {
		return "", database.ErrOpNotSupported
	}
	return name, nil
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
