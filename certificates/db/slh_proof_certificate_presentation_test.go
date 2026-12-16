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

func TestSLHProofPresentedLocalAndRenewedProvisioner(t *testing.T) {
	opened, err := New(&Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db"),
	})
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
	oldLeaf := []byte("historical local leaf")
	oldIssuer := []byte("historical issuer")
	if err := store.StorePresentedLocalSLHProofCertificate("jwk-id",
		oldLeaf, [][]byte{oldIssuer}, 64, 128, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCertificate("71"); !database.IsErrNotFound(err) {
		t.Fatalf("presented leaf was unexpectedly required in serial register: %v", err)
	}
	oldThumb := sha256.Sum256(oldLeaf)
	oldRecord, err := store.GetSLHProofCertificate(oldThumb, 1024)
	if err != nil || !bytes.Equal(oldRecord.LeafDER, oldLeaf) ||
		len(oldRecord.Chains) != 1 ||
		oldRecord.Chains[0].Origin != SLHProofLocalCertificate ||
		oldRecord.Chains[0].ProvisionerID != "jwk-id" {
		t.Fatalf("historical local path was not indexed: %v", err)
	}
	if err := store.StorePresentedLocalSLHProofCertificate("jwk-id",
		oldLeaf, [][]byte{oldIssuer}, 4, 128, 2); err == nil {
		t.Fatal("oversized presented local leaf was accepted")
	}

	issued := &x509.Certificate{
		Raw: []byte("renewed local leaf"), SerialNumber: big.NewInt(72),
	}
	issuer := &x509.Certificate{Raw: []byte("active issuer")}
	if err := store.StoreRenewedCertificateWithProvisioner(nil,
		issued, issuer); err == nil {
		t.Fatal("renewal without an authorized provisioner was stored")
	}
	if _, err := store.Get(certsTable, []byte("72")); !database.IsErrNotFound(err) {
		t.Fatalf("rejected renewal wrote the certificate: %v", err)
	}
	prov := &provisioner.JWK{ID: "jwk-id", Name: "jwk"}
	if err := store.StoreRenewedCertificateWithProvisioner(prov,
		issued, issuer); err != nil {
		t.Fatal(err)
	}
	data, err := store.GetCertificateData("72")
	if err != nil || data.Provisioner == nil ||
		data.Provisioner.ID != "jwk-id" {
		t.Fatalf("renewed certificate lost provisioner: %v", err)
	}
	newThumb := sha256.Sum256(issued.Raw)
	newRecord, err := store.GetSLHProofCertificate(newThumb, 1024)
	if err != nil || !bytes.Equal(newRecord.LeafDER, issued.Raw) ||
		len(newRecord.Chains) != 1 ||
		newRecord.Chains[0].ProvisionerID != "jwk-id" {
		t.Fatalf("new fingerprint lost the authorized provisioner: %v", err)
	}
}
