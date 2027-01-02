// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestValidateReplacement(t *testing.T) {
	prov := newACMEProv(t)
	account := &acme.Account{ID: "account"}
	leaf := &x509.Certificate{
		AuthorityKeyId: []byte{1, 2, 3},
		SerialNumber:   big.NewInt(128),
		DNSNames:       []string{"example.test"},
	}
	identifier, err := acme.ARIIdentifier(leaf)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &acme.Certificate{ID: "cert", AccountID: account.ID, OrderID: "order", Leaf: leaf}
	prior := &acme.Order{
		ID: "order", AccountID: account.ID, ProvisionerID: prov.GetID(),
		CertificateID: certificate.ID, Status: acme.StatusValid,
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "Example.Test"}},
	}
	// This unit isolates the conjunction of the persisted mandate and the
	// current provisioner policy. Neither can widen the other.
	for _, initial := range []bool{false, true} {
		for _, current := range []string{"", "exact", "overlap"} {
			prov.ReplacementIdentifierPolicy = current
			db := &acme.MockDB{
				MockGetCertificateBySerial: func(context.Context, string) (*acme.Certificate, error) { return certificate, nil },
				MockGetOrder:               func(context.Context, string) (*acme.Order, error) { return prior, nil },
			}
			ids := []acme.Identifier{{Type: acme.DNS, Value: "example.test"}, {Type: acme.DNS, Value: "extra.test"}}
			_, _, err := acme.CheckReplacement(t.Context(), db, account.ID, prov, ids, identifier, initial)
			if (err == nil) != (initial && current == "overlap") {
				t.Fatalf("initial overlap %t, current %q: %v", initial, current, err)
			}
		}
	}
	prov.ReplacementIdentifierPolicy = ""
	for _, tc := range []struct {
		name        string
		account     *acme.Account
		cert        *acme.Certificate
		order       *acme.Order
		identifiers []acme.Identifier
		storageErr  error
		wantError   bool
	}{
		{name: "same account and DNS", account: account, cert: certificate, order: prior,
			identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}},
		{name: "different account", account: &acme.Account{ID: "other"}, cert: certificate, order: prior,
			identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}, wantError: true},
		{name: "different identifiers", account: account, cert: certificate, order: prior,
			identifiers: []acme.Identifier{{Type: acme.DNS, Value: "other.test"}}, wantError: true},
		{name: "PoP marker alone", account: account, cert: certificate,
			order: &acme.Order{ID: "order", AccountID: account.ID, ProvisionerID: prov.GetID(), CertificateID: certificate.ID,
				Status: acme.StatusValid, Identifiers: []acme.Identifier{{Type: acme.PoP}}},
			identifiers: []acme.Identifier{{Type: acme.PoP}}, wantError: true},
		{name: "missing certificate", account: account, order: prior,
			identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}, wantError: true},
		{name: "storage failure", account: account, storageErr: errors.New("database unavailable"),
			identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &acme.MockDB{
				MockGetCertificateBySerial: func(_ context.Context, _ string) (*acme.Certificate, error) {
					return tc.cert, tc.storageErr
				},
				MockGetOrder: func(_ context.Context, _ string) (*acme.Order, error) {
					return tc.order, nil
				},
			}
			checked, err := validateReplacement(context.Background(), db,
				tc.account, prov, tc.identifiers, identifier)
			if (err != nil) != tc.wantError {
				t.Fatalf("validateReplacement() error = %v; want error %t", err, tc.wantError)
			}
			if !tc.wantError && checked != certificate {
				t.Fatal("replacement did not return the validated certificate")
			}
		})
	}
}
