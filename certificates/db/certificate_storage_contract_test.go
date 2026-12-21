// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/nosql/database"
)

type certificateTestRAProvisioner struct {
	provisioner.Interface
	raInfo *provisioner.RAInfo
}

func (p *certificateTestRAProvisioner) RAInfo() *provisioner.RAInfo {
	return p.raInfo
}

func openCertificateContractDB(t *testing.T, driver string) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "certificates")
	if driver == "bbolt" {
		path += ".db"
	}
	opened, err := New(&Config{Type: driver, DataSource: path})
	if err != nil {
		t.Fatal(err)
	}
	store := opened.(*DB)
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	if err := store.EnableSLHProofCertificateIndex(); err != nil {
		t.Fatal(err)
	}
	return store
}

func requireStoredCertificateBytes(t *testing.T, store *DB, serial string,
	want []byte,
) {
	t.Helper()
	got, err := store.Get(certsTable, []byte(serial))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("certificate %s changed: got %q, want %q", serial, got, want)
	}
}

func TestIssuedCertificateStorageKeepsSerialAndAttribution(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCertificateContractDB(t, driver)
			provisionerID := "issuer-one"
			provider := &certificateTestRAProvisioner{
				Interface: &provisioner.JWK{
					ID: provisionerID, Name: "local issuer", Type: "JWK",
				},
				raInfo: &provisioner.RAInfo{
					ProvisionerID: "ra-one", ProvisionerName: "RA",
					ProvisionerType: "JWK",
				},
			}
			leaf := &x509.Certificate{
				Raw: []byte("issued leaf"), SerialNumber: big.NewInt(42),
			}
			issuer := &x509.Certificate{Raw: []byte("issuer path")}
			if err := store.StoreCertificateChain(provider, leaf, issuer); err != nil {
				t.Fatal(err)
			}
			requireStoredCertificateBytes(t, store, "42", leaf.Raw)
			data, err := store.GetCertificateData("42")
			if err != nil || data.Provisioner == nil ||
				data.Provisioner.ID != provisionerID || data.RaInfo == nil ||
				data.RaInfo.ProvisionerID != "ra-one" {
				t.Fatalf("issued attribution was not stored: %v", err)
			}
			thumb := sha256.Sum256(leaf.Raw)
			record, err := store.GetSLHProofCertificate(thumb, 1<<20)
			if err != nil || len(record.Chains) != 1 ||
				record.Chains[0].Origin != SLHProofLocalCertificate ||
				record.Chains[0].ProvisionerID != provisionerID ||
				len(record.Chains[0].IssuerDER) != 1 ||
				!bytes.Equal(record.Chains[0].IssuerDER[0], issuer.Raw) {
				t.Fatalf("issued proof path was not stored: %v", err)
			}

			colliding := &x509.Certificate{
				Raw: []byte("different leaf"), SerialNumber: big.NewInt(42),
			}
			other := &provisioner.JWK{ID: "issuer-two", Name: "other", Type: "JWK"}
			if err := store.StoreCertificateChain(other, colliding, issuer); err == nil {
				t.Fatal("different leaf replaced an occupied serial")
			}
			if err := store.StoreCertificateChain(provider, leaf, issuer); err == nil {
				t.Fatal("repeat issuance was accepted")
			}
			requireStoredCertificateBytes(t, store, "42", leaf.Raw)
			data, err = store.GetCertificateData("42")
			if err != nil || data.Provisioner == nil ||
				data.Provisioner.ID != provisionerID || data.RaInfo == nil ||
				data.RaInfo.ProvisionerID != "ra-one" {
				t.Fatalf("collision changed the attribution: %v", err)
			}
			record, err = store.GetSLHProofCertificate(thumb, 1<<20)
			if err != nil || len(record.Chains) != 1 {
				t.Fatalf("collision changed the original path: %v", err)
			}
			otherThumb := sha256.Sum256(colliding.Raw)
			if _, err := store.GetSLHProofCertificate(otherThumb, 1<<20); !database.IsErrNotFound(err) {
				t.Fatalf("rejected leaf was indexed: %v", err)
			}

			reserved := []byte(`{"provisioner":{"id":"reserved"}}`)
			if err := store.Set(certsDataTable, []byte("43"), reserved); err != nil {
				t.Fatal(err)
			}
			blocked := &x509.Certificate{
				Raw: []byte("blocked leaf"), SerialNumber: big.NewInt(43),
			}
			if err := store.StoreCertificateChain(provider, blocked, issuer); err == nil {
				t.Fatal("occupied attribution was overwritten")
			}
			if _, err := store.Get(certsTable, []byte("43")); !database.IsErrNotFound(err) {
				t.Fatalf("rejected leaf was stored: %v", err)
			}
			got, err := store.Get(certsDataTable, []byte("43"))
			if err != nil || !bytes.Equal(got, reserved) {
				t.Fatalf("reserved attribution changed: %v", err)
			}
			blockedThumb := sha256.Sum256(blocked.Raw)
			if _, err := store.GetSLHProofCertificate(blockedThumb, 1<<20); !database.IsErrNotFound(err) {
				t.Fatalf("rejected leaf was indexed: %v", err)
			}
		})
	}
}

func TestRenewedCertificateStorageKeepsAttributionAndRejectsCollision(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCertificateContractDB(t, driver)
			provider := &provisioner.JWK{
				ID: "renewal-issuer", Name: "renewal issuer", Type: "JWK",
			}
			oldLeaf := &x509.Certificate{
				Raw: []byte("old leaf"), SerialNumber: big.NewInt(71),
			}
			issuer := &x509.Certificate{Raw: []byte("issuer")}
			if err := store.StoreCertificateChain(provider, oldLeaf, issuer); err != nil {
				t.Fatal(err)
			}
			renewed := &x509.Certificate{
				Raw: []byte("renewed leaf"), SerialNumber: big.NewInt(72),
			}
			if err := store.StoreRenewedCertificate(oldLeaf, renewed, issuer); err != nil {
				t.Fatal(err)
			}
			requireStoredCertificateBytes(t, store, "72", renewed.Raw)
			data, err := store.GetCertificateData("72")
			if err != nil || data.Provisioner == nil ||
				data.Provisioner.ID != provider.GetID() {
				t.Fatalf("renewal lost the provisioner: %v", err)
			}
			thumb := sha256.Sum256(renewed.Raw)
			record, err := store.GetSLHProofCertificate(thumb, 1<<20)
			if err != nil || len(record.Chains) != 1 ||
				record.Chains[0].ProvisionerID != provider.GetID() {
				t.Fatalf("renewal lost its indexed path: %v", err)
			}

			collision := &x509.Certificate{
				Raw: []byte("another renewal"), SerialNumber: big.NewInt(72),
			}
			if err := store.StoreRenewedCertificate(oldLeaf, collision, issuer); err == nil {
				t.Fatal("renewal replaced an occupied serial")
			}
			requireStoredCertificateBytes(t, store, "72", renewed.Raw)
			data, err = store.GetCertificateData("72")
			if err != nil || data.Provisioner == nil ||
				data.Provisioner.ID != provider.GetID() {
				t.Fatalf("collision changed renewal attribution: %v", err)
			}
			collisionThumb := sha256.Sum256(collision.Raw)
			if _, err := store.GetSLHProofCertificate(collisionThumb, 1<<20); !database.IsErrNotFound(err) {
				t.Fatalf("rejected renewal was indexed: %v", err)
			}

			missingOld := &x509.Certificate{SerialNumber: big.NewInt(73)}
			withoutData := &x509.Certificate{
				Raw: []byte("leaf without old data"), SerialNumber: big.NewInt(74),
			}
			if err := store.StoreRenewedCertificate(missingOld, withoutData, issuer); err != nil {
				t.Fatal(err)
			}
			requireStoredCertificateBytes(t, store, "74", withoutData.Raw)
			if _, err := store.GetCertificateData("74"); !database.IsErrNotFound(err) {
				t.Fatalf("missing old attribution was invented: %v", err)
			}
			if err := store.Set(certsDataTable, []byte("77"),
				[]byte(`{"provisioner":`)); err != nil {
				t.Fatal(err)
			}
			corruptOld := &x509.Certificate{SerialNumber: big.NewInt(77)}
			withoutTrustedData := &x509.Certificate{
				Raw:          []byte("leaf after unreadable old data"),
				SerialNumber: big.NewInt(78),
			}
			if err := store.StoreRenewedCertificate(corruptOld,
				withoutTrustedData, issuer); err != nil {
				t.Fatal(err)
			}
			requireStoredCertificateBytes(t, store, "78", withoutTrustedData.Raw)
			if _, err := store.GetCertificateData("78"); !database.IsErrNotFound(err) {
				t.Fatalf("unreadable old attribution was copied: %v", err)
			}
			if err := store.StoreRenewedCertificate(oldLeaf,
				&x509.Certificate{SerialNumber: big.NewInt(75)}, issuer); err == nil {
				t.Fatal("incomplete renewal was accepted")
			}
			if _, err := store.Get(certsTable, []byte("75")); !database.IsErrNotFound(err) {
				t.Fatalf("incomplete renewal wrote a leaf: %v", err)
			}
		})
	}
}

func TestIssuedCertificateStorageRejectsIncompleteInput(t *testing.T) {
	store := openCertificateContractDB(t, "bbolt")
	for _, chain := range [][]*x509.Certificate{
		nil,
		{nil},
		{{Raw: []byte("missing serial")}},
		{{Raw: []byte("zero serial"), SerialNumber: big.NewInt(0)}},
		{{SerialNumber: big.NewInt(76)}},
	} {
		if err := store.StoreCertificateChain(nil, chain...); err == nil {
			t.Fatalf("incomplete certificate was stored: %+v", chain)
		}
	}
}
