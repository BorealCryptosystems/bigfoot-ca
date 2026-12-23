// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestScopedPolicyAtFinalization(t *testing.T) {
	ctx := context.Background()
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "account.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	}()
	db, err := acmedb.New(raw)
	if err != nil {
		t.Fatal(err)
	}
	ap := &provisioner.ACME{
		Type: "ACME", Name: "acme", ID: "prov", RequireEAB: true,
		Options: &provisioner.Options{
			X509: &provisioner.X509Options{
				DeniedNames: &policy.X509NameOptions{DNSDomains: []string{"prov.example.org"}},
			},
		},
	}
	if err := ap.Init(provisioner.Config{Claims: config.GlobalProvisionerClaims}); err != nil {
		t.Fatal(err)
	}
	key, err := db.CreateExternalAccountKey(ctx, ap.GetID(), "ref")
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	public := jwk.Public()
	account := &acme.Account{
		Key: &public, Status: acme.StatusValid, ProvisionerID: ap.GetID(), ProvisionerName: ap.GetName(),
		LocationPrefix: "https://ca.example.org/acme/acme/account/",
	}
	if err := db.CreateAccountWithEAB(ctx, account, key); err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		Status: acme.StatusReady, AccountID: account.ID, ProvisionerID: ap.GetID(),
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "account.example.org"}},
	}
	check := func(allow bool) {
		t.Helper()
		if err := validateFinalizationPolicies(ctx, db, ap, order); (err == nil) != allow {
			t.Fatalf("expected allowed=%t, got %v", allow, err)
		}
	}
	check(true)
	bound, err := db.GetExternalAccountKeyByAccountID(ctx, ap.GetID(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	bound.Policy = &acme.Policy{X509: acme.X509Policy{Denied: acme.PolicyNames{DNSNames: []string{"account.example.org"}}}}
	if err := db.CompareAndSwapExternalAccountPolicy(ctx, ap.GetID(), bound, nil); err != nil {
		t.Fatal(err)
	}
	check(false)
	order.Identifiers[0].Value = "prov.example.org"
	check(false)
	order.Identifiers[0].Value = "allowed.example.org"
	check(true)
	order.AccountID = "missing"
	check(false)
}
