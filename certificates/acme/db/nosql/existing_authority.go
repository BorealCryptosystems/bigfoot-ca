// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"fmt"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// NewForExistingAuthority opens a previously initialized ACME store without
// creating tables. The durable authority role and v3 markers remain the CA
// caller's responsibility. A missing table is never repaired at startup.
func NewForExistingAuthority(store *authoritydb.DB) (*DB, error) {
	if store == nil || store.DB == nil {
		return nil, errors.New("existing ACME authority store is unavailable")
	}
	inspector, ok := store.DB.(interface {
		TableExists([]byte) (bool, error)
	})
	if !ok {
		return nil, errors.New("existing ACME table inventory is unavailable")
	}
	for _, table := range TableNames() {
		exists, err := inspector.TableExists(table)
		if err != nil || !exists {
			return nil, fmt.Errorf("ACME table %s is absent or unavailable", table)
		}
	}
	return newWithExistingTables(store), nil
}
