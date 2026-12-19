// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/smallstep/nosql"
)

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
			if err := store.Set([]byte("acme_account_order_meta_v1"),
				[]byte("complete"), []byte("v1")); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			order := &acme.Order{
				AccountID: "issuer", ProvisionerID: "provisioner",
				Status:    acme.StatusValid,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateOrder(ctx, order); err != nil {
				t.Fatal(err)
			}
			certificate := &x509.Certificate{
				DNSNames: []string{"example.test"},
			}
			stored := &acme.Certificate{OrderID: order.ID, AccountID: "issuer"}
			account := &acme.Account{
				ID: "other", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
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
			certificate.DNSNames = append(certificate.DNSNames,
				"second.example.test")
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("partial name authorization was accepted")
			}
			certificate.DNSNames = certificate.DNSNames[:1]
			certificate.EmailAddresses = []string{"person@example.test"}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("email SAN was silently ignored")
			}
			certificate.EmailAddresses = nil
			certificate.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.test"}}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("URI SAN was silently ignored")
			}
			certificate.URIs = nil
			certificate.DNSNames = nil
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
			certificate.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != nil {
				t.Fatalf("valid IP authorization was denied: %v", got)
			}
			certificate.IPAddresses = nil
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
			certificate.DNSNames = []string{"*.wild.example.test"}
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != nil {
				t.Fatalf("valid wildcard authorization was denied: %v", got)
			}
			certificate.DNSNames = []string{"example.test"}
			stored.OrderID = "missing-order"
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got == nil || got == denied {
				t.Fatal("missing issuance order did not produce a diagnostic refusal")
			}
			stored.OrderID = order.ID
			stored.AccountID = "other"
			if got := kemNameRevocationAuthorization(ctx, db, stored,
				certificate, account, denied); got != denied {
				t.Fatal("order and certificate account mismatch was accepted")
			}
			stored.AccountID = "issuer"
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
