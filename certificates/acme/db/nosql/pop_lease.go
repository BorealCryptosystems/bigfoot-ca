// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"reflect"
	"sync"

	"github.com/smallstep/nosql"
)

var popLeaseRegistry = struct {
	sync.Mutex
	active map[nosql.DB]struct{}
}{active: make(map[nosql.DB]struct{})}

// AcquirePoPLease prevents two CA objects in this process from serving PoP
// on one database handle. Local stores use the storage driver's file lock
// across processes; SQL stores coordinate their PoP transitions through
// durable transaction comparisons. A reload reuses the original adapter
// and worker instead.
func (db *DB) AcquirePoPLease() (func(), error) {
	if db == nil || db.db == nil || !db.popSupported ||
		!reflect.TypeOf(db.db).Comparable() {
		return nil, errors.New("ACME PoP backend cannot be leased")
	}
	popLeaseRegistry.Lock()
	defer popLeaseRegistry.Unlock()
	if _, exists := popLeaseRegistry.active[db.db]; exists {
		return nil, errors.New("ACME PoP already has an active CA on this database")
	}
	popLeaseRegistry.active[db.db] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			popLeaseRegistry.Lock()
			delete(popLeaseRegistry.active, db.db)
			popLeaseRegistry.Unlock()
		})
	}, nil
}
