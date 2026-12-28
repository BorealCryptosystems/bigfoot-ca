// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/smallstep/nosql/database"
)

func TestSLHProofCertificateIndexBackendTransactionRollback(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			opened, err := New(&Config{
				Type:       driver,
				DataSource: filepath.Join(t.TempDir(), "rollback.db"),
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
			leaf := []byte("rollback leaf")
			thumbprint := sha256.Sum256(leaf)
			tx := new(database.Tx)
			tx.Set(certsTable, []byte("85"), leaf)
			tx.Set(certsDataTable, []byte("85"), []byte("{}"))
			tx.Set(slhProofCertificateTable, thumbprint[:], []byte("record"))
			// Compare against a different value after staging all three writes. The
			// transaction must roll back each staged record when this check fails.
			tx.Cmp(certsTable, []byte("85"), []byte("wrong leaf"))
			if err := store.Update(tx); err == nil {
				t.Fatalf("transaction failure not observed: %v", err)
			}
			if _, err := store.Get(certsTable, []byte("85")); !database.IsErrNotFound(err) {
				t.Fatalf("leaf committed without index: %v", err)
			}
			if _, err := store.Get(certsDataTable, []byte("85")); !database.IsErrNotFound(err) {
				t.Fatalf("provisioner data committed without index: %v", err)
			}
			if _, err := store.Get(slhProofCertificateTable, thumbprint[:]); !database.IsErrNotFound(err) {
				t.Fatalf("index committed despite failed transaction: %v", err)
			}

		})
	}
}

func TestSLHProofCertificateIndexIssuedDERAfterRestart(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "SLH test issuer"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "SLH test leaf"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "issued.db")
			configuration := &Config{Type: driver, DataSource: path}
			opened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			store := opened.(*DB)
			if err := store.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			if err := store.StoreCertificateChain(nil, leaf, issuer); err != nil {
				t.Fatal(err)
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			reopened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			restarted := reopened.(*DB)
			if err := restarted.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			thumbprint := sha256.Sum256(leafDER)
			record, err := restarted.GetSLHProofCertificate(thumbprint, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(record.LeafDER, leafDER) || len(record.Chains) != 1 ||
				len(record.Chains[0].IssuerDER) != 1 ||
				!bytes.Equal(record.Chains[0].IssuerDER[0], issuerDER) {
				t.Fatal("issued leaf or issuer DER changed after restart")
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
				[][]byte{record.LeafDER}, composite.ChainOptions{
					Time: now, Purpose: x509.ExtKeyUsageClientAuth, DERLimits: limits,
					MaxCertificates: 2, MaxCRLs: 1,
					MaxPolicyWork: 10000, MaxNameWork: 10000,
				}); err != nil {
				t.Fatalf("stored issued chain is invalid: %v", err)
			}

		})
	}
}
