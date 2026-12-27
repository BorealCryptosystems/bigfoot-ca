// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhProofTestAuthorityID(t *testing.T) string {
	t.Helper()
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value)
}

func TestConfigureSLHProofHTTP(t *testing.T) {
	profile := slhdsa.Profiles()[0].String()
	for _, test := range []struct {
		name    string
		profile string
		enabled bool
		id      bool
		driver  string
		db      bool
		accept  bool
	}{
		{name: "classic unchanged", profile: "classic", accept: true},
		{name: "classic opt in without id", profile: "classic", enabled: true, db: true, driver: "bbolt"},
		{name: "SLH without id", profile: profile, db: true, driver: "bbolt"},
		{name: "SLH without db", profile: profile, id: true},
		{name: "SLH bbolt", profile: profile, id: true, db: true, driver: "bbolt", accept: true},
		{name: "SLH Badger", profile: profile, id: true, db: true, driver: "badgerv2", accept: true},
		{name: "SLH Badger v1", profile: profile, id: true, db: true, driver: "badgerv1", accept: true},
		{name: "SLH Badger alias", profile: profile, id: true, db: true, driver: "badger", accept: true},
		{name: "SLH SQL without opened database", profile: profile, id: true, db: true, driver: "postgresql"},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := ""
			if test.id {
				id = slhProofTestAuthorityID(t)
			}
			configuration := &config.Config{AuthorityConfig: &config.AuthConfig{
				AuthorityID: id,
				X509Profile: test.profile,
				SLHProof: &config.SLHProofOptions{
					Enabled: test.enabled,
				},
			}}
			var database db.AuthDB
			if test.db {
				if test.driver == "postgresql" {
					// The gate refuses a configuration without an opened database.
					configuration.DB = &db.Config{Type: test.driver}
				} else {
					configuration.DB = &db.Config{
						Type: test.driver, DataSource: filepath.Join(t.TempDir(), "proof.db"),
					}
					var err error
					database, err = db.New(configuration.DB)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := database.Shutdown(); err != nil {
							t.Error(err)
						}
					})
				}
			}
			a := &Authority{config: configuration, db: database}
			err := a.ConfigureSLHProofHTTP()
			if (err == nil) != test.accept {
				t.Fatalf("HTTP SLH-DSA gate: %v", err)
			}
			if test.accept && configuration.SLHProofActive() && a.slhProofReplay == nil {
				t.Fatal("HTTP SLH-DSA replay store was not configured")
			}
		})
	}
}
