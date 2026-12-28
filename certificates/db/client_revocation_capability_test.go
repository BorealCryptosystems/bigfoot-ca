// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/x509"
	"github.com/smallstep/nosql/database"
	"math/big"
	"testing"
)

func TestClientRevocationStoreCapabilities(t *testing.T) {
	for _, store := range []*DB{nil, {}, {DB: &database.NotSupportedDB{}}} {
		if store.CanCheckClientRevocation() {
			t.Fatal("missing store accepted for client revocation")
		}
	}
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCRLTestDB(t, crlTestConfig(t, driver))
			defer func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			if !store.CanCheckClientRevocation() {
				t.Fatal("qualified bounded store was rejected")
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(42),
				Raw:          []byte("public client certificate"),
			}
			if err := store.StoreCertificate(leaf); err != nil {
				t.Fatal(err)
			}
			if ok, err := store.HasExactIssuedClientCertificate(leaf); err != nil || !ok {
				t.Fatal("exact certificate not found")
			}
			leaf.Raw = []byte("substituted certificate")
			if ok, err := store.HasExactIssuedClientCertificate(leaf); err != nil || ok {
				t.Fatal("substituted certificate accepted")
			}
			if revoked, err := store.IsClientCertificateRevoked("42"); err != nil || revoked {
				t.Fatal("absent revocation not active")
			}
			if err := store.Set(revokedCertsTable, []byte("42"), []byte("{}")); err != nil {
				t.Fatal(err)
			}
			if revoked, err := store.IsClientCertificateRevoked("42"); err != nil || !revoked {
				t.Fatal("stored revocation not enforced")
			}
		})
	}
}
