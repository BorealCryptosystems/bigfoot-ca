//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/nosql/database"
)

// This test uses two independent CA database handles on a real PostgreSQL
// server. BIGFOOT_TEST_SLH_POSTGRES_DSN must identify an isolated test database.
func TestPostgreSQLSLHProofCertificateIndexTwoInstances(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_TEST_SLH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("BIGFOOT_TEST_SLH_POSTGRES_DSN is absent")
	}
	open := func() *DB {
		t.Helper()
		value, err := New(&Config{Type: "postgresql", DataSource: dsn})
		if err != nil {
			t.Fatal("opening the PostgreSQL certificate test database failed")
		}
		store := value.(*DB)
		if _, err := store.EnablePostgreSQLSLHProofCertificateIndex(dsn, ""); err != nil {
			_ = store.Shutdown()
			t.Fatalf("enabling PostgreSQL certificate index failed: %v", err)
		}
		return store
	}
	first := open()
	defer first.Shutdown()
	second := open()
	defer second.Shutdown()

	leaf := &x509.Certificate{
		Raw: []byte("shared PostgreSQL leaf"), SerialNumber: big.NewInt(901),
	}
	initialIssuer := &x509.Certificate{Raw: []byte("issuer variant 0")}
	if err := first.StoreCertificateChain(nil, leaf, initialIssuer); err != nil {
		t.Fatal(err)
	}
	const writers = 32
	var group sync.WaitGroup
	failures := make(chan error, writers)
	for index := 1; index < writers; index++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			store := first
			if index%2 == 1 {
				store = second
			}
			issuer := []byte(fmt.Sprintf("issuer variant %d", index))
			if err := store.StorePresentedLocalSLHProofCertificate("jwk-id",
				leaf.Raw, [][]byte{issuer}, 128, 256, 2); err != nil {
				failures <- err
			}
		}(index)
	}
	group.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("concurrent PostgreSQL certificate path failed: %v", err)
	}
	thumbprint := sha256.Sum256(leaf.Raw)
	record, err := second.GetSLHProofCertificate(thumbprint, 1<<20)
	count := 0
	if record != nil {
		count = len(record.Chains)
	}
	if err != nil || count != writers ||
		!bytes.Equal(record.LeafDER, leaf.Raw) {
		t.Fatalf("cross-instance paths were lost: count=%d err=%v",
			count, err)
	}
	seen := make(map[string]bool, writers)
	for _, chain := range record.Chains {
		if chain.Origin != SLHProofLocalCertificate || len(chain.IssuerDER) != 1 {
			t.Fatal("PostgreSQL path lost its origin or issuer")
		}
		issuer := string(chain.IssuerDER[0])
		if seen[issuer] {
			t.Fatalf("duplicate PostgreSQL path %q", issuer)
		}
		seen[issuer] = true
		if issuer == string(initialIssuer.Raw) {
			if chain.ProvisionerID != "" {
				t.Fatal("initial PostgreSQL path changed its provisioner")
			}
		} else if chain.ProvisionerID != "jwk-id" {
			t.Fatal("presented PostgreSQL path lost its provisioner")
		}
	}
	for index := 0; index < writers; index++ {
		if !seen[fmt.Sprintf("issuer variant %d", index)] {
			t.Fatalf("PostgreSQL issuer variant %d was lost", index)
		}
	}
	colliding := &x509.Certificate{
		Raw: []byte("different PostgreSQL leaf"), SerialNumber: big.NewInt(901),
	}
	if err := second.StoreCertificateChain(nil, colliding, initialIssuer); err == nil {
		t.Fatal("PostgreSQL serial collision replaced an issued leaf")
	}
	stored, err := first.Get(certsTable, []byte("901"))
	if err != nil || !bytes.Equal(stored, leaf.Raw) {
		t.Fatalf("PostgreSQL serial collision changed the leaf: %v", err)
	}
	collidingThumb := sha256.Sum256(colliding.Raw)
	if _, err := second.GetSLHProofCertificate(collidingThumb, 1<<20); err == nil {
		t.Fatal("rejected PostgreSQL leaf was indexed")
	}
	if _, err := second.GetSLHProofCertificate(thumbprint, 128); err == nil {
		t.Fatal("PostgreSQL path resolution exceeded its aggregate read limit")
	}
	largeLeaf := &x509.Certificate{
		Raw: []byte("large PostgreSQL resolution leaf"), SerialNumber: big.NewInt(903),
	}
	largeIssuerOne := &x509.Certificate{Raw: bytes.Repeat([]byte{0x61}, 320<<10)}
	largeIssuerTwo := &x509.Certificate{Raw: bytes.Repeat([]byte{0x62}, 320<<10)}
	if err := first.StoreCertificateChain(nil, largeLeaf, largeIssuerOne); err != nil {
		t.Fatal(err)
	}
	if err := second.StorePresentedLocalSLHProofCertificate("jwk-id",
		largeLeaf.Raw, [][]byte{largeIssuerTwo.Raw},
		512<<10, 768<<10, 2); err != nil {
		t.Fatalf("second PostgreSQL path was blocked by a read limit: %v", err)
	}
	largeThumb := sha256.Sum256(largeLeaf.Raw)
	if _, err := first.GetSLHProofCertificate(largeThumb, 768<<10); err == nil {
		t.Fatal("PostgreSQL history larger than HTTP body was resolved under body limit")
	}
	largeRecord, err := second.GetSLHProofCertificate(largeThumb, 1<<20)
	if err != nil || largeRecord == nil || len(largeRecord.Chains) != 2 {
		t.Fatalf("PostgreSQL history was not resolved under its separate limit: %v", err)
	}
	if err := first.StorePresentedLocalSLHProofCertificate("jwk-id",
		largeLeaf.Raw, [][]byte{largeIssuerTwo.Raw},
		512<<10, 768<<10, 2); err != nil {
		t.Fatalf("deduplicated PostgreSQL path write failed: %v", err)
	}
	largeRecord, err = second.GetSLHProofCertificate(largeThumb, 1<<20)
	if err != nil || largeRecord == nil || len(largeRecord.Chains) != 2 {
		t.Fatalf("deduplicated PostgreSQL paths changed: %v", err)
	}
	absent := sha256.Sum256([]byte("absent PostgreSQL leaf"))
	if _, err := second.GetSLHProofCertificate(absent, 1<<20); err == nil {
		t.Fatal("unknown PostgreSQL fingerprint was accepted")
	}
	if err := second.StorePresentedLocalSLHProofCertificate("jwk-id",
		[]byte("historical presented leaf"), [][]byte{[]byte("old issuer")},
		64, 128, 2); err != nil {
		t.Fatalf("historical local presentation failed: %v", err)
	}
	newLeaf := &x509.Certificate{
		Raw:          []byte("new leaf after historical presentation"),
		SerialNumber: big.NewInt(902),
	}
	if err := second.StoreRenewedCertificateWithProvisioner(
		&provisioner.JWK{ID: "jwk-id", Name: "jwk"}, newLeaf,
		&x509.Certificate{Raw: []byte("current issuer")}); err != nil {
		t.Fatalf("renewed PostgreSQL certificate lost explicit provisioner: %v", err)
	}
	data, err := second.GetCertificateData("902")
	if err != nil || data.Provisioner == nil || data.Provisioner.ID != "jwk-id" {
		t.Fatalf("renewed PostgreSQL provisioner data is absent: %v", err)
	}
	newThumb := sha256.Sum256(newLeaf.Raw)
	newRecord, err := second.GetSLHProofCertificate(newThumb, 1024)
	if err != nil || len(newRecord.Chains) != 1 ||
		newRecord.Chains[0].ProvisionerID != "jwk-id" {
		t.Fatalf("renewed PostgreSQL fingerprint lost provisioner: %v", err)
	}
	rollbackSerial := []byte("904")
	if _, err := second.Get(certsTable, rollbackSerial); !database.IsErrNotFound(err) {
		t.Fatal("rollback fixture serial is not absent")
	}
	rollback := new(database.Tx)
	rollback.Set(certsTable, rollbackSerial, []byte("uncommitted leaf"))
	rollback.Set(slhProofCertificatePathTable,
		bytes.Repeat([]byte{0xff}, 256), []byte("invalid oversized key"))
	if err := second.Update(rollback); err == nil {
		t.Fatal("PostgreSQL transaction accepted an oversized index key")
	}
	if _, err := second.Get(certsTable, rollbackSerial); !database.IsErrNotFound(err) {
		t.Fatal("failed PostgreSQL transaction committed a leaf")
	}
	if err := first.Shutdown(); err != nil {
		t.Fatal("closing first PostgreSQL CA failed")
	}
	if err := second.Shutdown(); err != nil {
		t.Fatal("closing second PostgreSQL CA failed")
	}
	restarted := open()
	defer restarted.Shutdown()
	restored, err := restarted.GetSLHProofCertificate(thumbprint, 1<<20)
	if err != nil || len(restored.Chains) != writers {
		t.Fatalf("historical PostgreSQL paths did not survive restart: %v", err)
	}
	pathBytes, err := json.Marshal(SLHProofIssuerChain{
		IssuerDER: [][]byte{[]byte("issuer variant 0")},
		Origin:    SLHProofLocalCertificate,
	})
	if err != nil {
		t.Fatal(err)
	}
	pathDigest := sha256.Sum256(pathBytes)
	pathKey := append(append([]byte{}, thumbprint[:]...), pathDigest[:]...)
	if err := restarted.Set(slhProofCertificatePathTable, pathKey,
		[]byte("tampered path")); err != nil {
		t.Fatal("altering the test path failed")
	}
	if _, err := restarted.GetSLHProofCertificate(thumbprint, 1<<20); err == nil {
		t.Fatal("PostgreSQL path hash mismatch was accepted")
	}
	if err := restarted.Set(slhProofCertificatePathTable, pathKey,
		pathBytes); err != nil {
		t.Fatal("restoring the test path failed")
	}
	if err := restarted.Set(slhProofCertificateTable, thumbprint[:],
		[]byte("different leaf")); err != nil {
		t.Fatal("altering the test leaf failed")
	}
	if _, err := restarted.GetSLHProofCertificate(thumbprint, 1<<20); err == nil {
		t.Fatal("PostgreSQL fingerprint mismatch was accepted")
	}
	if err := restarted.Set(slhProofCertificateTable, thumbprint[:], leaf.Raw); err != nil {
		t.Fatal("restoring the test leaf failed")
	}
	if _, err := restarted.GetSLHProofCertificate(thumbprint, 1<<20); err != nil {
		t.Fatalf("restored PostgreSQL certificate path is unreadable: %v", err)
	}
}
