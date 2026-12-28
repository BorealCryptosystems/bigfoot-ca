// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/smallstep/nosql/database"

// ValidateLocalMaintenance checks the existing offline maintenance profile
// without filesystem or network access. Only canonical compiled local drivers
// are accepted. Directory stores require explicit file I/O; single-file stores
// ignore that setting. Aliases, unknown, shared and omitted drivers are refused.
// The caller passes the validated setting to WithBadgerFileLoadingMode or its
// configuration adapter when opening the store. This check does not acquire
// ownership, validate paths or authorize a repair: those remain the caller's
// responsibility, with all writers stopped and a verified backup before repair.
func ValidateLocalMaintenance(driver, fileLoadingMode string) error {
	canonical, err := CanonicalLocalDriver(driver)
	if err != nil {
		return err
	}
	if canonical != driver {
		return database.ErrOpNotSupported
	}
	if canonical != BBoltDriver && fileLoadingMode != BadgerFileIO {
		return database.ErrOpNotSupported
	}
	return nil
}
