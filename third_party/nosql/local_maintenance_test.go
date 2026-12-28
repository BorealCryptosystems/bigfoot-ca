// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestLocalMaintenanceConfiguration(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			_, capabilityErr := nosql.CanonicalLocalDriver(driver)
			for _, mode := range []string{"", nosql.BadgerMemoryMap, nosql.BadgerFileIO, "unrecognized"} {
				t.Run("mode-"+mode, func(t *testing.T) {
					err := nosql.ValidateLocalMaintenance(driver, mode)
					if capabilityErr != nil || driver != "bbolt" && mode != nosql.BadgerFileIO {
						if !errors.Is(err, database.ErrOpNotSupported) {
							t.Fatalf("unsupported maintenance configuration accepted: %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					store, err := nosql.New(driver, filepath.Join(t.TempDir(), "store"), nosql.WithBadgerFileLoadingMode(mode))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := store.Close(); err != nil {
							t.Error(err)
						}
					})
					if err := store.CreateTable([]byte("fixture")); err != nil {
						t.Fatal(err)
					}
					if err := store.Set([]byte("fixture"), []byte("record"), []byte("value")); err != nil {
						t.Fatal(err)
					}
					got, err := store.Get([]byte("fixture"), []byte("record"))
					if err != nil || string(got) != "value" {
						t.Fatalf("validated real store unusable: %v", err)
					}
				})
			}
		})
	}
	for _, driver := range []string{"mysql", "postgresql", "badger", "BBOLT", "badgerV1", "", "unknown"} {
		t.Run("refused-"+driver, func(t *testing.T) {
			if err := nosql.ValidateLocalMaintenance(driver, nosql.BadgerFileIO); err == nil {
				t.Fatal("noncanonical or nonlocal driver accepted")
			}
		})
	}
}
