//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"os"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestValueCapacityValidationNeverCreates(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL fixture required")
	}
	if err := testutil.CheckFixtureDatabase(t.Context(), "postgresql", dsn, "proofs"); err != nil {
		t.Fatal("unexpected fixture database")
	}
	owner := new(DB)
	if err := owner.Open(dsn); err != nil {
		t.Fatal("isolated fixture unavailable")
	}
	t.Cleanup(func() {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	})
	table := []byte("capacity_validation")
	if exists, err := owner.TableExists(table); err != nil || exists {
		t.Fatal("capacity fixture is not new")
	}
	t.Cleanup(func() {
		if err := owner.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	if err := owner.EnsureValueCapacity(table, 1<<20, false); err == nil {
		t.Fatal("validation of absent table succeeded")
	}
	if exists, err := owner.TableExists(table); err != nil || exists {
		t.Fatal("validation created a table")
	}
	if err := owner.EnsureValueCapacity(table, 1<<20, true); err != nil {
		t.Fatal("explicit preparation failed", err)
	}
	if err := owner.EnsureValueCapacity(table, 1<<20, false); err != nil {
		t.Fatal("prepared table rejected", err)
	}
	reader := new(DB)
	if err := reader.Open(dsn, database.WithSQLSchemaValidationOnly()); err != nil {
		t.Fatal("validation handle unavailable")
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := reader.EnsureValueCapacity(table, 1<<20, true); err == nil {
		t.Fatal("validation-only handle admitted migration")
	}
	if err := reader.EnsureValueCapacity(table, 1<<20, false); err != nil {
		t.Fatal("validation-only handle rejected prepared table", err)
	}
	for _, invalid := range []int{0, -1, database.MaxBoundedGetValueBytes + 1} {
		if err := owner.EnsureValueCapacity(table, invalid, false); err == nil {
			t.Fatal("invalid size accepted")
		}
	}
}
