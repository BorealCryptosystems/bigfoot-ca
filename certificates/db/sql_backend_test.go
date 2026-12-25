// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

func TestSQLDriverBoundary(t *testing.T) {
	for _, store := range []nosql.DB{nil, (*mysql.DB)(nil), (*postgresql.DB)(nil), &database.NotSupportedDB{}} {
		owner := &DB{DB: store}
		if sqlBackend(store) != "" || owner.CanCheckClientRevocation() || owner.qualifiedCRLOwnership() ||
			owner.EnsureClassicSQLValueCapacity([]byte("test"), 64, false) == nil ||
			owner.VerifyACMESQLTransportCapacity(64) == nil {
			t.Fatalf("unsupported SQL adapter %T exposed a service capability", store)
		}
	}
	for name, store := range map[string]nosql.DB{nosql.MySQLDriver: &mysql.DB{}, nosql.PostgreSQLDriver: &postgresql.DB{}} {
		if _, disabled := store.(*database.NotSupportedDB); disabled {
			if sqlBackend(store) != "" {
				t.Fatal("disabled adapter recognized")
			}
			continue
		}
		if sqlBackend(store) != name {
			t.Fatalf("missing adapter %s", name)
		}
	}
}
