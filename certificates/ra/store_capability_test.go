// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
)

func TestRAStoreCapabilities(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := db.OpenForRole(&db.Config{
				Type:       driver,
				DataSource: filepath.Join(t.TempDir(), "authority.db"),
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			for _, configured := range []string{"bbolt", "badgerv1", "badgerv2", "mysql", "postgresql", "unknown"} {
				cfg := &config.Config{DB: &db.Config{Type: configured}}
				err := checkJournalStore(store, cfg)
				if driver == "bbolt" && configured == "bbolt" {
					if err != nil {
						t.Fatal(err)
					}
				} else if err == nil {
					t.Fatalf("incompatible actual store accepted under %s", configured)
				}
			}
			if err := checkJournalStore(store, nil); err == nil {
				t.Fatal("absent configuration accepted")
			}
			if driver == "bbolt" {
				actual := store.DB
				store.DB = &interruptionStore{DB: actual}
				err := checkJournalStore(store, &config.Config{DB: &db.Config{Type: driver}})
				store.DB = actual
				if err != nil {
					t.Fatal("interruption observer hid the actual store capability", err)
				}
			}
		})
	}
	if err := checkJournalStore(nil, &config.Config{DB: &db.Config{Type: "bbolt"}}); err == nil {
		t.Fatal("absent handle accepted")
	}
}

func TestRAStoreConfiguration(t *testing.T) {
	t.Setenv("BIGFOOT_RA_CRASH_ENGINE", "")
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof := recoveryProof{
		Identity: uuid.NewString(),
		Peer:     Fingerprint(public),
		Key: config.RAPublicKey{
			Type:      "OKP",
			Curve:     "Ed25519",
			ID:        "store-capability",
			Algorithm: "EdDSA",
			X:         encoding.EncodeToString(public),
		},
	}
	cfg := proof.config(t, t.TempDir())
	for _, driver := range []string{"bbolt", "mysql", "postgresql", "BBOLT", "badger", "badgerv1", "badgerv2", "unknown"} {
		t.Run(driver, func(t *testing.T) {
			cfg.DB.Type = driver
			err := cfg.ValidateRAOperations()
			_, omitted := nosql.DriverScope(driver)
			admitted := driver == "bbolt" || driver == "mysql" || driver == "postgresql"
			if admitted && omitted == nil {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unqualified RA driver accepted")
			}
		})
	}
}
