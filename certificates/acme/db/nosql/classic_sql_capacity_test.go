// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
)

type classicCapacityStore struct {
	nosql.DB
	seen    map[string]int
	migrate bool
	fail    string
}

func (store *classicCapacityStore) EnsureClassicSQLValueCapacity(
	table []byte, requiredBytes int, migrate bool,
) error {
	store.seen[string(table)] = requiredBytes
	store.migrate = migrate
	if string(table) == store.fail {
		return errors.New("incompatible BLOB")
	}
	return nil
}

func TestClassicSQLACMECapacityChecksEveryAffectedTable(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.sqlShared = true
	store := &classicCapacityStore{
		DB: db.db, seen: make(map[string]int),
	}
	db.db = store
	if err := db.EnsureClassicSQLACMECapacity(false); err != nil {
		t.Fatal(err)
	}
	if store.migrate {
		t.Fatal("service preflight requested DDL")
	}
	for _, table := range []string{
		"acme_accounts", "acme_authzs", "acme_orders",
		"acme_classic_finalization", "acme_classic_finalization_serial",
		"acme_classic_finalization_result",
		"acme_classic_finalization_barrier",
		"acme_classic_finalization_owner", "acme_certs",
		"acme_serial_certs_index",
	} {
		if store.seen[table] <= 0 {
			t.Fatalf("capacity preflight omitted %s", table)
		}
	}
	if store.seen["acme_classic_finalization"] != 2<<20 ||
		store.seen["acme_orders"] != 4<<20 {
		t.Fatal("intent or order capacity differs from the code limit")
	}
	store.fail = "acme_classic_finalization_result"
	if err := db.EnsureClassicSQLACMECapacity(false); err == nil ||
		!strings.Contains(err.Error(), store.fail) {
		t.Fatalf("incompatible BLOB was not refused: %v", err)
	}
}
