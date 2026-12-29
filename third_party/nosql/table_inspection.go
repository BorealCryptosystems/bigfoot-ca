// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/smallstep/nosql/database"

// TableExists inspects schema through a known nosql driver, without creation
// or record reads. Owners may expose their handle through NoSQLDB, as for
// ValidateDistinctSameDriverHandles; they need not forward a new method.
// This SDK storage primitive does not acquire ownership or transfer closure.
func TableExists(store database.DB, table []byte) (bool, error) {
	if err := database.ValidateBoundedGet(table, 1); err != nil {
		return false, err
	}
	handle, err := driverHandle(store)
	if err != nil {
		return false, err
	}
	inspector, ok := handle.Interface().(interface {
		TableExists([]byte) (bool, error)
	})
	if !ok {
		return false, database.ErrOpNotSupported
	}
	return inspector.TableExists(table)
}
