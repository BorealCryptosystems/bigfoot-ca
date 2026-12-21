// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	acmenosql "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql"
)

func TestStartRequiresVerifiedBackupAndExistingCapacity(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			root := t.TempDir()
			maintenancetest.PrivateDirectory(t, root)
			path := filepath.Join(root, "ca.db")
			var options []nosql.Option
			if driver != "bbolt" {
				options = append(options,
					nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
			}
			store, err := nosql.New(driver, path, options...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			acmeStore, err := acmenosql.New(store)
			if err != nil {
				t.Fatal(err)
			}
			if err := acmeStore.ConfigurePoP(4, 4, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := acmeStore.ReconcilePoP(context.Background(),
				time.Now()); err != nil {
				t.Fatal(err)
			}
			authority := &authoritydb.DB{DB: store}
			if _, err := Start(store, store, authority, driver, path, path,
				filepath.Join(root, "wrong"), 5, 4, 32<<10); err == nil {
				t.Fatal("changed capacity was accepted for offline repair")
			}
			backupPath := filepath.Join(root, "verified")
			session, err := Start(store, store, authority, driver,
				path, path, backupPath, 4, 4, 32<<10)
			if err != nil {
				t.Fatal(err)
			}
			if session.ACME == nil || session.Backup == nil ||
				session.Backup.ACME != session.Backup.Authority ||
				len(session.Backup.ACME.Files) == 0 ||
				len(session.Backup.ACME.SourceFiles) == 0 {
				t.Fatal("verified shared backup was incomplete")
			}
			if _, err := Start(store, store, authority, driver, path, path,
				backupPath, 4, 4, 32<<10); err == nil {
				t.Fatal("existing backup was overwritten")
			}
		})
	}
}
