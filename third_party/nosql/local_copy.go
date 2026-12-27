// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/smallstep/nosql/database"

// OpenLocalCopy opens an existing, independently copied local store for
// verification. The caller controls its path/ancestors and owns the returned
// handle, which it must close. Only canonical compiled local drivers are
// accepted. No shared connection or driver fallback is attempted. The native
// open can perform its ordinary journal processing; no PKI operation runs.
// File loading choices belong here, not to the verification consumer.
func OpenLocalCopy(driver, path string) (DB, error) {
	canonical, err := CanonicalLocalDriver(driver)
	if err != nil {
		return nil, err
	}
	if canonical != driver {
		return nil, database.ErrOpNotSupported
	}
	if _, err := InspectLocalStore(driver, path, ""); err != nil {
		return nil, err
	}
	return New(driver, path, WithBadgerFileLoadingMode(BadgerFileIO))
}
