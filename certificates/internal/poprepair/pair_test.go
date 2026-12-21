// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql"
)

func TestCopyOpenedPair(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, shared := range []bool{false, true} {
			name := "separate"
			if shared {
				name = "shared"
			}
			t.Run(driver+"/"+name, func(t *testing.T) {
				root := t.TempDir()
				maintenancetest.PrivateDirectory(t, root)
				acmePath := filepath.Join(root, "acme.db")
				authorityPath := filepath.Join(root, "authority.db")
				var options []nosql.Option
				if driver != "bbolt" {
					options = append(options,
						nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
				}
				acmeStore, err := nosql.New(driver, acmePath, options...)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = acmeStore.Close() })
				authorityStore := acmeStore
				if shared {
					authorityPath = acmePath
				} else {
					authorityStore, err = nosql.New(driver, authorityPath,
						options...)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = authorityStore.Close() })
				}
				stores := []nosql.DB{acmeStore}
				if !shared {
					stores = append(stores, authorityStore)
				}
				for _, store := range stores {
					if err := store.CreateTable([]byte("proof")); err != nil {
						t.Fatal(err)
					}
					if err := store.Set([]byte("proof"), []byte("order"),
						[]byte("durable")); err != nil {
						t.Fatal(err)
					}
				}
				backup, err := CopyOpenedPair(acmeStore, authorityStore, driver,
					acmePath, authorityPath, filepath.Join(root, "backup"))
				if err != nil {
					t.Fatal(err)
				}
				if backup.ACME == nil || backup.Authority == nil ||
					shared != (backup.ACME == backup.Authority) {
					t.Fatal("shared database identity was not preserved")
				}
				if _, err := CopyOpenedPair(acmeStore, authorityStore, driver,
					acmePath, authorityPath, filepath.Join(root, "backup")); err == nil {
					t.Fatal("existing backup was overwritten")
				}
			})
		}
	}
}

func TestCopyOpenedPairRejectsMismatchedIdentity(t *testing.T) {
	root := t.TempDir()
	maintenancetest.PrivateDirectory(t, root)
	path := filepath.Join(root, "source.db")
	store, err := nosql.New("bbolt", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := CopyOpenedPair(store, store, "bbolt", path,
		filepath.Join(root, "other.db"), filepath.Join(root, "backup")); err == nil {
		t.Fatal("shared handle with distinct paths was accepted")
	}
	if _, err := CopyOpenedPair(store, store, "bbolt", path, path,
		path); err == nil {
		t.Fatal("backup overlapping source was accepted")
	}
}
