// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
)

func TestPoPChallengeRequiresProvisionerID(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "accounts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	db, err := acmedb.New(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stored, authenticated, directory string
		allow                                  bool
	}{
		{"valid", "id", "id", "id", true},
		{"name-only", "", "", "id", false},
		{"name-only-in-storage", "", "id", "id", false},
		{"name-only-in-request", "id", "", "id", false},
		{"foreign", "other", "id", "id", false},
		{"empty", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			public := key.Public()
			account := &acme.Account{
				ProvisionerName: "shared-name", ProvisionerID: tc.stored,
				Status: acme.StatusValid, Key: &public,
			}
			if err := db.CreateAccount(t.Context(), account); err != nil {
				t.Fatal(err)
			}
			account.ProvisionerID = tc.authenticated
			challenge := &acme.Challenge{Type: acme.POP01, AccountID: account.ID, Status: acme.StatusPending}
			result, err := validatePoPChallenge(t.Context(), db, account, tc.directory, "authorization", challenge, nil)
			if tc.allow {
				if err != nil || result != challenge || result.Status != acme.StatusPending {
					t.Fatalf("POST-as-GET changed or rejected the challenge: %v", err)
				}
			} else if err == nil || result != nil {
				t.Fatal("challenge returned without matching provisioner IDs")
			}
		})
	}
}
