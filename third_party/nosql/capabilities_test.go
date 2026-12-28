// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

func TestStoreCapabilities(t *testing.T) {
	absent := []database.DB{
		nil, (*bolt.DB)(nil), (*badgerV1.DB)(nil), (*badgerV2.DB)(nil),
		(*mysql.DB)(nil), (*postgresql.DB)(nil), &database.NotSupportedDB{},
	}
	for _, store := range absent {
		if database.ScopeOf(store) != database.UnavailableTransactions {
			t.Fatalf("absent driver %T exposed transactions", store)
		}
	}
	cases := []struct {
		name     string
		store    database.DB
		expected database.TransactionScope
	}{
		{"bbolt", &bolt.DB{}, database.ExclusiveFileTransactions},
		{"badgerv1", &badgerV1.DB{}, database.ExclusiveFileTransactions},
		{"badgerv2", &badgerV2.DB{}, database.ExclusiveFileTransactions},
		{"mysql", &mysql.DB{}, database.SharedTransactions},
		{"postgresql", &postgresql.DB{}, database.SharedTransactions},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expected := tc.expected
			if _, disabled := tc.store.(*database.NotSupportedDB); disabled {
				expected = database.UnavailableTransactions
			}
			if got := database.ScopeOf(tc.store); got != expected {
				t.Fatalf("scope %v, expected %v", got, expected)
			}
			if expected != database.ExclusiveFileTransactions {
				return
			}
			owner, err := nosql.New(tc.name, filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := owner.Close(); err != nil {
					t.Error(err)
				}
			}()
			table := []byte("bounded")
			if err := owner.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			if err := owner.Set(table, []byte("key"), []byte("public value")); err != nil {
				t.Fatal(err)
			}
			reader := owner.(database.DurableStore)
			if _, err := reader.GetBounded(table, []byte("key"), 1); err == nil {
				t.Fatal("declared bounded capability returned an oversized value")
			}
			if _, err := reader.GetBounded(table, []byte("key"), 64); err != nil {
				t.Fatal(err)
			}
		})
	}
}
