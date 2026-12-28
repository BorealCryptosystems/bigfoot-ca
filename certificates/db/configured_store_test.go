// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

func TestConfiguredStoreOptions(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2", "unknown"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store")
			for _, config := range []Config{
				{Type: driver, DataSource: path, MaxOpenConns: -1},
				{Type: driver, DataSource: path, MaxOpenConns: 2},
				{Type: driver, DataSource: path, SQLOperationTimeout: "2s"},
			} {
				if opened, err := OpenForRole(&config); err == nil {
					if closeErr := opened.Shutdown(); closeErr != nil {
						t.Error(closeErr)
					}
					t.Fatal("invalid store options accepted")
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid configuration changed the store path")
				}
			}
		})
	}
}

func TestConfiguredSharedStoreOptions(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := OpenForRole(&Config{
				Type:                strings.ToUpper(backend.name),
				DataSource:          backend.dsn,
				MaxOpenConns:        2,
				SQLOperationTimeout: "2s",
			})
			if err != nil {
				t.Fatal("configured shared store could not open")
			}
			defer func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			if !store.SQLSchemaValidationOnly() || database.ScopeOf(store.DB) != database.SharedTransactions {
				t.Fatal("shared service lost its schema validation boundary")
			}
			table := []byte("opening_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
			inspector, ok := store.DB.(interface{ TableExists([]byte) (bool, error) })
			if !ok {
				t.Fatal("shared store does not expose table inspection")
			}
			checkAbsent := func() {
				t.Helper()
				found, err := inspector.TableExists(table)
				if err != nil {
					t.Fatal(err)
				}
				if found {
					t.Fatal("service created an absent schema table")
				}
			}
			checkAbsent()
			if err := store.CreateTable(table); err == nil {
				t.Fatal("service was allowed to create a schema table")
			}
			checkAbsent()
		})
	}
}
