// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"reflect"

	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

// ErrInvalidHandlePair means that a pair does not resolve to distinct handles
// of the same available nosql driver. It contains no connection information.
var ErrInvalidHandlePair = errors.New("nosql: distinct handles of one driver required")

// A fixed bound prevents malformed wrapper chains from causing an unbounded
// traversal. Ordinary configured owners add one layer, well below this limit.
const maxHandleWrappers = 8

// HandleTransactionScope resolves a known driver's ownership capability through
// existing NoSQLDB owners. It performs no I/O and exposes no native handle.
func HandleTransactionScope(store database.DB) (database.TransactionScope, error) {
	handle, err := driverHandle(store)
	if err != nil {
		return database.UnavailableTransactions, err
	}
	return database.ScopeOf(handle.Interface().(database.DB)), nil
}

// ValidateDistinctSameDriverHandles checks handle identity without I/O. An
// owner may expose its borrowed nosql handle through NoSQLDB() database.DB;
// at most eight such wrappers are accepted. A missing, typed-nil, unknown or
// omitted driver, a different driver, and the same underlying handle fail.
//
// Different handles do not prove different physical targets or restoration
// domains, particularly for shared stores. The owner must separately validate
// those targets. This check neither acquires ownership nor transfers closure;
// callers keep using their original owners for all storage operations.
func ValidateDistinctSameDriverHandles(first, second database.DB) error {
	a, err := driverHandle(first)
	if err != nil {
		return err
	}
	b, err := driverHandle(second)
	if err != nil {
		return err
	}
	if a.Type() != b.Type() || a.Pointer() == b.Pointer() {
		return ErrInvalidHandlePair
	}
	return nil
}

func driverHandle(store database.DB) (reflect.Value, error) {
	for depth := 0; depth <= maxHandleWrappers; depth++ {
		if store == nil {
			break
		}
		value := reflect.ValueOf(store)
		if value.Kind() == reflect.Pointer && value.IsNil() {
			break
		}
		// Omitted drivers alias one common unsupported type, so these
		// comparisons deliberately do not use duplicate type-switch cases.
		known := value.Type() == reflect.TypeOf((*bolt.DB)(nil)) ||
			value.Type() == reflect.TypeOf((*badgerV1.DB)(nil)) ||
			value.Type() == reflect.TypeOf((*badgerV2.DB)(nil)) ||
			value.Type() == reflect.TypeOf((*mysql.DB)(nil)) ||
			value.Type() == reflect.TypeOf((*postgresql.DB)(nil)) ||
			optionalHandle(store)
		if known {
			if database.ScopeOf(store) == database.UnavailableTransactions {
				return reflect.Value{}, ErrInvalidHandlePair
			}
			return value, nil
		}
		if depth == maxHandleWrappers {
			break
		}
		owner, ok := store.(interface{ NoSQLDB() database.DB })
		if !ok {
			break
		}
		store = owner.NoSQLDB()
	}
	return reflect.Value{}, ErrInvalidHandlePair
}
