// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/smallstep/nosql/database"

// CheckValueCapacity checks a known driver's existing schema and transport
// without permission to migrate. Owners are resolved as for TableExists.
// Shared drivers must implement both capacity checks; lack of the capability
// is an error. File drivers already use the bounded format's value ceiling.
func CheckValueCapacity(store database.DB, table []byte, requiredBytes int) error {
	if err := database.ValidateBoundedGet(table, requiredBytes); err != nil {
		return err
	}
	handle, err := driverHandle(store)
	if err != nil {
		return err
	}
	db := handle.Interface().(database.DB)
	if database.ScopeOf(db) == database.ExclusiveFileTransactions {
		return nil
	}
	capacity, ok := db.(database.ValueCapacity)
	if !ok {
		return database.ErrOpNotSupported
	}
	if err := capacity.EnsureValueCapacity(table, requiredBytes, false); err != nil {
		return err
	}
	return capacity.VerifyValueTransportCapacity(requiredBytes)
}
