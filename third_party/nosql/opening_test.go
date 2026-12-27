// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

func TestDriverScope(t *testing.T) {
	cases := []struct {
		name     string
		compiled database.DB
		scope    database.TransactionScope
	}{
		{"bbolt", &bolt.DB{}, database.ExclusiveFileTransactions},
		{"badger", &badgerV1.DB{}, database.ExclusiveFileTransactions},
		{"badgerv1", &badgerV1.DB{}, database.ExclusiveFileTransactions},
		{"badgerv2", &badgerV2.DB{}, database.ExclusiveFileTransactions},
		{"mysql", &mysql.DB{}, database.SharedTransactions},
		{"postgresql", &postgresql.DB{}, database.SharedTransactions},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{tc.name, strings.ToUpper(tc.name)} {
				got, err := nosql.DriverScope(name)
				if _, disabled := tc.compiled.(*database.NotSupportedDB); disabled {
					if got != database.UnavailableTransactions || !errors.Is(err, database.ErrOpNotSupported) {
						t.Fatal("omitted driver advertised a usable capability")
					}
				} else if err != nil || got != tc.scope {
					t.Fatalf("scope %v, error %v; expected %v", got, err, tc.scope)
				}
			}
		})
	}
	for _, name := range []string{"", "sqlite", "postgres", " bbolt", "mysql "} {
		got, err := nosql.DriverScope(name)
		if err == nil || got != database.UnavailableTransactions {
			t.Fatalf("unsupported driver %q accepted", name)
		}
	}
}

func TestConnectionLimitOptions(t *testing.T) {
	for _, name := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store")
			for _, limit := range []int{-1, 2} {
				store, err := nosql.New(name, path, nosql.WithMaxOpenConns(limit))
				if err == nil {
					if closeErr := store.Close(); closeErr != nil {
						t.Error(closeErr)
					}
					t.Fatal("incompatible connection limit accepted")
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("rejected option created or changed the store path")
				}
			}
			if _, err := nosql.DriverScope(name); err != nil {
				// The omitted build variant was exercised above, not skipped.
				return
			}
			store, err := nosql.New(name, path, nosql.WithMaxOpenConns(0))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if store != nil {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				}
			}()
			table, key := []byte("opening"), []byte("key")
			if err := store.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(table, key, []byte("public record")); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store = nil
			reopened, err := nosql.New(name, path, nosql.WithMaxOpenConns(0))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			}()
			value, err := reopened.Get(table, key)
			if err != nil || string(value) != "public record" {
				t.Fatalf("reopened value %q, error %v", value, err)
			}
		})
	}
	var options database.Options
	if err := nosql.WithMaxOpenConns(3)(&options); err != nil || options.MaxOpenConns != 3 {
		t.Fatal("positive connection limit was not retained")
	}
	if err := nosql.WithMaxOpenConns(-1)(&options); err == nil || options.MaxOpenConns != 3 {
		t.Fatal("invalid connection limit changed the options")
	}
}
