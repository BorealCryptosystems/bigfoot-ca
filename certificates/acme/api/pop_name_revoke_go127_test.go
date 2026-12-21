// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
)

func nameRevocationCertificate(t *testing.T, dns []string, ips []net.IP,
	emails []string, uris []*url.URL,
) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		DNSNames:       dns,
		IPAddresses:    ips,
		EmailAddresses: emails,
		URIs:           uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestMLKEMNameRevocationAuthorizationRealStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := acmeNoSQL.New(store)
			if err != nil {
				t.Fatal(err)
			}
			initializeEmptyACMEOrdersV3Test(t, store, db)
			ctx := context.Background()
			issuerKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
				"sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			issuerPublic := issuerKey.Public()
			issuer := &acme.Account{
				Key: &issuerPublic, Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			}
			if err := db.CreateAccount(ctx, issuer); err != nil {
				t.Fatal(err)
			}
			order := &acme.Order{
				AccountID: issuer.ID, ProvisionerID: "provisioner",
				Status:      acme.StatusPending,
				ExpiresAt:   time.Now().Add(time.Hour),
				Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
			}
			if err := db.CreateOrder(ctx, order); err != nil {
				t.Fatal(err)
			}
			certificate := nameRevocationCertificate(t,
				[]string{"example.test"}, nil, nil, nil)
			stored := &acme.Certificate{OrderID: order.ID, AccountID: issuer.ID}
			otherKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
				"sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			otherPublic := otherKey.Public()
			account := &acme.Account{
				Key: &otherPublic, Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			}
			if err := db.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			denied := acme.NewError(acme.ErrorUnauthorizedType,
				"account is not authorized")
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("account without authorization was accepted")
			}
			authorization := &acme.Authorization{
				AccountID: account.ID,
				Identifier: acme.Identifier{Type: acme.DNS,
					Value: "example.test"},
				Status:    acme.StatusValid,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateAuthorization(ctx, authorization); err != nil {
				t.Fatal(err)
			}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != nil {
				t.Fatalf("authorized name was denied: %v", got)
			}
			certificate = nameRevocationCertificate(t,
				[]string{"example.test", "second.example.test"}, nil, nil, nil)
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("partial name authorization was accepted")
			}
			certificate = nameRevocationCertificate(t,
				[]string{"example.test"}, nil,
				[]string{"person@example.test"}, nil)
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("email SAN was silently ignored")
			}
			certificate = nameRevocationCertificate(t,
				[]string{"example.test"}, nil, nil,
				[]*url.URL{{Scheme: "spiffe", Host: "example.test"}})
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("URI SAN was silently ignored")
			}
			certificate = nameRevocationCertificate(t, nil, nil, nil, nil)
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("certificate without names was accepted")
			}
			ipAuthz := &acme.Authorization{
				AccountID: account.ID,
				Identifier: acme.Identifier{Type: acme.IP,
					Value: "127.0.0.1"},
				Status:    acme.StatusValid,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateAuthorization(ctx, ipAuthz); err != nil {
				t.Fatal(err)
			}
			certificate = nameRevocationCertificate(t, nil,
				[]net.IP{net.ParseIP("127.0.0.1")}, nil, nil)
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != nil {
				t.Fatalf("valid IP authorization was denied: %v", got)
			}
			certificate = nameRevocationCertificate(t,
				[]string{"example.test"}, nil, nil, nil)
			wildcardAuthz := &acme.Authorization{
				AccountID: account.ID,
				Identifier: acme.Identifier{Type: acme.DNS,
					Value: "wild.example.test"},
				Wildcard: true, Status: acme.StatusValid,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateAuthorization(ctx, wildcardAuthz); err != nil {
				t.Fatal(err)
			}
			certificate = nameRevocationCertificate(t,
				[]string{"*.wild.example.test"}, nil, nil, nil)
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != nil {
				t.Fatalf("valid wildcard authorization was denied: %v", got)
			}
			certificate = nameRevocationCertificate(t,
				[]string{"example.test"}, nil, nil, nil)
			stored.OrderID = "missing-order"
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got == nil || got == denied {
				t.Fatal("missing issuance order did not produce a diagnostic refusal")
			}
			stored.OrderID = order.ID
			stored.AccountID = account.ID
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("order and certificate account mismatch was accepted")
			}
			stored.AccountID = issuer.ID
			account.ProvisionerID = "foreign"
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("foreign provisioner was accepted")
			}
			account.ProvisionerID = "provisioner"
			entries, err := store.List([]byte("acme_pop_authz_name_index"))
			if err != nil {
				t.Fatal(err)
			}
			var indexKey []byte
			for _, entry := range entries {
				if bytes.Equal(entry.Value, []byte(authorization.ID)) {
					indexKey = append([]byte(nil), entry.Key...)
					break
				}
			}
			if len(indexKey) == 0 {
				t.Fatal("valid name authorization had no persistent index")
			}
			if err := store.Set([]byte("acme_pop_authz_name_index"),
				indexKey, []byte("missing-id")); err != nil {
				t.Fatal(err)
			}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got == nil ||
				got.Status != http.StatusInternalServerError {
				t.Fatalf("corrupt index did not produce a diagnostic 500: %v", got)
			}
			account.Status = acme.StatusDeactivated
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("deactivated account was accepted")
			}
		})
	}
}
