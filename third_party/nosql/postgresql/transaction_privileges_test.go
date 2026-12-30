//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestAtomicSQLDMLOnly(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		if target.Name != "postgresql" {
			continue
		}
		adminDSN := target.DSN
		admin := &DB{}
		if err := admin.Open(adminDSN); err != nil {
			t.Fatal("fixture administration connection failed")
		}
		t.Cleanup(func() {
			if err := admin.Close(); err != nil {
				t.Error("fixture administration close failed")
			}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			t.Fatal(err)
		}
		user := "atomic_" + hex.EncodeToString(entropy[:8])
		password := hex.EncodeToString(entropy[8:])
		table := []byte(user + "_data")
		limits := database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}
		if err := admin.EnsureTransactionCapacity(table, limits, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := admin.DeleteTable(table); err != nil {
				t.Error("fixture table cleanup failed")
			}
		})

		parsed, err := url.Parse(target.DSN)
		if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
			t.Fatal("fixture requires a PostgreSQL URL")
		}
		if _, err := admin.db.ExecContext(ctx, "CREATE ROLE "+quoteIdentifier(user)+" LOGIN PASSWORD '"+password+"'"); err != nil {
			t.Fatal("restricted role creation failed")
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			_, a := admin.db.ExecContext(cleanup, "DROP OWNED BY "+quoteIdentifier(user))
			_, b := admin.db.ExecContext(cleanup, "DROP ROLE "+quoteIdentifier(user))
			if a != nil || b != nil {
				t.Error("restricted role cleanup failed")
			}
		})
		databaseName := strings.TrimPrefix(parsed.Path, "/")
		for _, statement := range []string{
			"GRANT CONNECT ON DATABASE " + quoteIdentifier(databaseName) + " TO " + quoteIdentifier(user),
			"GRANT USAGE ON SCHEMA public TO " + quoteIdentifier(user),
			"GRANT SELECT,INSERT,UPDATE,DELETE ON " + quoteIdentifier(string(table)) + " TO " + quoteIdentifier(user),
		} {
			if _, err := admin.db.ExecContext(ctx, statement); err != nil {
				t.Fatal("restricted grant failed")
			}
		}
		parsed.User = url.UserPassword(user, password)
		runtimeDSN := parsed.String()

		runtime := &DB{}
		if err := runtime.Open(runtimeDSN, database.WithSQLSchemaValidationOnly()); err != nil {
			t.Fatal("restricted connection failed")
		}
		t.Cleanup(func() {
			if err := runtime.Close(); err != nil {
				t.Error("restricted connection close failed")
			}
		})
		if err := runtime.EnsureTransactionCapacity(table, limits, false); err != nil {
			t.Fatal("DML-only schema validation failed", err)
		}
		if err := runtime.Modify(ctx, limits, func(tx database.WriteTransaction) error {
			return tx.Set(table, []byte("identity"), []byte("committed"))
		}); err != nil {
			t.Fatal(err)
		}
		if err := runtime.View(ctx, limits, func(tx database.ReadTransaction) error {
			value, err := tx.Get(table, []byte("identity"))
			if err != nil {
				return err
			}
			if string(value) != "committed" {
				t.Fatal("restricted read mismatch")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Prove database privileges, not only the driver's validation-only flag.
		forbidden := quoteIdentifier(user + "_forbidden")
		if _, err := runtime.db.ExecContext(ctx, "CREATE TABLE "+forbidden+" (nkey INTEGER)"); err == nil {
			_, _ = admin.db.ExecContext(ctx, "DROP TABLE "+forbidden)
			t.Fatal("runtime account retained DDL privilege")
		}
	}
}
