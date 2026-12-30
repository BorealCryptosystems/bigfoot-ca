//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"testing"
)

func TestAtomicSchemaRejectsPrefixIdentity(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		if target.Name != "mysql" {
			continue
		}
		db := &DB{}
		if err := db.Open(target.DSN); err != nil {
			t.Fatal("fixture connection failed")
		}
		defer db.Close()
		table := "atomic_prefix_" + uuid.New().String()[:8]
		ctx, cancel := db.operationContext()
		defer cancel()
		statement := fmt.Sprintf("CREATE TABLE %s (nkey VARBINARY(1024) NOT NULL, nvalue MEDIUMBLOB NULL, PRIMARY KEY(nkey(255))) ENGINE=InnoDB", quoteIdentifier(table))
		if _, err := db.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
		defer db.DeleteTable([]byte(table))
		limits := database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}
		for _, prepare := range []bool{false, true} {
			if err := db.EnsureTransactionCapacity([]byte(table), limits, prepare); err == nil {
				t.Fatal("prefix-only key identity accepted")
			}
		}
	}
}
