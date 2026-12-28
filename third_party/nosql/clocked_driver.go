// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/smallstep/nosql/database"

// ClockedDriverScope reports a compiled driver's transaction scope only when
// it declares atomic time predicates. It performs no I/O, acquires no ownership
// and does not establish store health or authorization. The opened handle must
// separately implement database.ClockedUpdater. Unknown, omitted and incapable
// drivers return an error; aliases follow CanonicalDriver's resolution.
func ClockedDriverScope(driver string) (database.TransactionScope, error) {
	store, err := newDriver(driver)
	if err != nil {
		return database.UnavailableTransactions, err
	}
	scope := database.ScopeOf(store)
	if _, ok := store.(database.ClockedUpdater); !ok || scope == database.UnavailableTransactions {
		return database.UnavailableTransactions, database.ErrOpNotSupported
	}
	return scope, nil
}
