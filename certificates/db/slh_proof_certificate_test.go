// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/smallstep/nosql/database"
)

func TestSLHProofCertificateIndexExactDERAndHistoricalIssuer(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "certificates")
			if driver == "bbolt" {
				path += ".db"
			}
			configuration := &Config{Type: driver, DataSource: path}
			opened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			store := opened.(*DB)
			closed := false
			t.Cleanup(func() {
				if !closed {
					if err := store.Shutdown(); err != nil {
						t.Error(err)
					}
				}
			})
			if _, err := store.List(slhProofCertificateTable); !database.IsErrNotFound(err) {
				t.Fatalf("SLH proof index created before activation: %v", err)
			}
			if err := store.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			leafOne := &x509.Certificate{Raw: []byte("leaf one"), SerialNumber: big.NewInt(42)}
			leafTwo := &x509.Certificate{Raw: []byte("leaf two"), SerialNumber: big.NewInt(42)}
			issuerOne := &x509.Certificate{Raw: []byte("issuer one")}
			issuerTwo := &x509.Certificate{Raw: []byte("issuer two")}
			if err := store.StoreCertificateChain(nil, leafOne, issuerOne); err != nil {
				t.Fatal(err)
			}
			if err := store.StoreCertificateChain(nil, leafTwo, issuerTwo); err != nil {
				t.Fatal(err)
			}
			thumbOne := sha256.Sum256(leafOne.Raw)
			thumbTwo := sha256.Sum256(leafTwo.Raw)
			for _, item := range []struct {
				thumb  [sha256.Size]byte
				leaf   []byte
				issuer []byte
			}{
				{thumbOne, leafOne.Raw, issuerOne.Raw},
				{thumbTwo, leafTwo.Raw, issuerTwo.Raw},
			} {
				record, err := store.GetSLHProofCertificate(item.thumb, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(record.LeafDER, item.leaf) || len(record.Chains) != 1 ||
					len(record.Chains[0].IssuerDER) != 1 ||
					!bytes.Equal(record.Chains[0].IssuerDER[0], item.issuer) {
					t.Fatal("fingerprint did not select the exact historical chain")
				}
			}
			if err := store.StoreCertificateChain(nil, leafOne, issuerTwo); err != nil {
				t.Fatal(err)
			}
			crossSigned, err := store.GetSLHProofCertificate(thumbOne, 1<<20)
			if err != nil || len(crossSigned.Chains) != 2 ||
				!bytes.Equal(crossSigned.Chains[0].IssuerDER[0], issuerOne.Raw) ||
				!bytes.Equal(crossSigned.Chains[1].IssuerDER[0], issuerTwo.Raw) {
				t.Fatalf("cross-signed issuer paths were not preserved: %v", err)
			}
			for _, provisionerID := range []string{"external-a", "external-b"} {
				if err := store.StorePresentedSLHProofCertificate(provisionerID,
					leafOne.Raw, [][]byte{issuerOne.Raw}, 64, 128, 2); err != nil {
					t.Fatal(err)
				}
			}
			registered, err := store.GetSLHProofCertificate(thumbOne, 1<<20)
			if err != nil || len(registered.Chains) != 4 ||
				registered.Chains[2].Origin != SLHProofExternalCertificate ||
				registered.Chains[2].ProvisionerID != "external-a" ||
				registered.Chains[3].ProvisionerID != "external-b" {
				t.Fatalf("external provisioner context was not isolated: %v", err)
			}
			if err := store.StorePresentedSLHProofCertificate("external-c",
				leafOne.Raw, [][]byte{issuerOne.Raw}, 8, 128, 2); err == nil {
				t.Fatal("oversized external leaf accepted")
			}
			if err := store.StorePresentedSLHProofCertificate("external-c",
				leafOne.Raw, [][]byte{issuerOne.Raw}, 64, 16, 2); err == nil {
				t.Fatal("oversized external chain accepted")
			}
			if err := store.StorePresentedSLHProofCertificate("",
				leafOne.Raw, [][]byte{issuerOne.Raw}, 64, 128, 2); err == nil {
				t.Fatal("missing external provisioner accepted")
			}
			largeLeaf := &x509.Certificate{
				Raw:          bytes.Repeat([]byte{0x5a}, 65<<10),
				SerialNumber: big.NewInt(43),
			}
			if err := store.StoreCertificateChain(nil, largeLeaf, issuerOne); err != nil {
				t.Fatalf("issuance above the S02 proof certificate limit failed: %v", err)
			}
			largeThumb := sha256.Sum256(largeLeaf.Raw)
			if _, err := store.GetSLHProofCertificate(largeThumb, 64<<10); err == nil {
				t.Fatal("proof lookup exceeded the configured record limit")
			}
			if record, err := store.GetSLHProofCertificate(largeThumb, 1<<20); err != nil ||
				!bytes.Equal(record.LeafDER, largeLeaf.Raw) {
				t.Fatalf("large public certificate was not indexed: %v", err)
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			closed = true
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
			if _, err := restarted.GetSLHProofCertificate(thumbOne, 1<<20); err != nil {
				t.Fatalf("historical issuer missing after restart: %v", err)
			}
			absent := sha256.Sum256([]byte("absent"))
			if _, err := restarted.GetSLHProofCertificate(absent, 1<<20); !database.IsErrNotFound(err) {
				t.Fatalf("unknown fingerprint accepted: %v", err)
			}
			if err := restarted.Set(slhProofCertificateTable, thumbOne[:], []byte(`{"leafDER":"d3Jvbmc=","chains":[{}]}`)); err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.GetSLHProofCertificate(thumbOne, 1<<20); err == nil {
				t.Fatal("mismatched fingerprint accepted")
			}
			ambiguous := []byte(`{"leafDER":"bGVhZiBvbmU=","chains":[{"issuerDER":[]}],"chains":[{"issuerDER":[]}]}`)
			if err := restarted.Set(slhProofCertificateTable, thumbOne[:], ambiguous); err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.GetSLHProofCertificate(thumbOne, 1<<20); err == nil {
				t.Fatal("duplicate chain field accepted")
			}
		})
	}
}

func TestSLHProofCertificateIndexBackendTransactionRollback(t *testing.T) {
	opened, err := New(&Config{
		Type:       "bbolt",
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
}

func TestSLHProofCertificateIndexConcurrentPaths(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "concurrent")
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
			leaf := &x509.Certificate{Raw: []byte("same leaf"), SerialNumber: big.NewInt(99)}
			const writers = 32
			var wg sync.WaitGroup
			failures := make(chan error, writers)
			for index := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					issuer := &x509.Certificate{Raw: []byte(fmt.Sprintf("issuer %d", index))}
					if err := store.StoreCertificateChain(nil, leaf, issuer); err != nil {
						failures <- err
					}
				}()
			}
			wg.Wait()
			close(failures)
			for err := range failures {
				t.Errorf("concurrent certificate path lost: %v", err)
			}
			thumbprint := sha256.Sum256(leaf.Raw)
			record, err := store.GetSLHProofCertificate(thumbprint, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if len(record.Chains) != writers {
				t.Fatalf("concurrent issuer paths: count=%d err=%v", len(record.Chains), err)
			}
		})
	}
}

func TestSLHProofCertificateIndexPathRecords(t *testing.T) {
	opened, err := New(&Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "paths.db"),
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
	leaf := &x509.Certificate{Raw: bytes.Repeat([]byte{0x31}, 1024), SerialNumber: big.NewInt(91)}
	issuerOne := &x509.Certificate{Raw: bytes.Repeat([]byte{0x41}, 96<<10)}
	issuerTwo := &x509.Certificate{Raw: bytes.Repeat([]byte{0x42}, 96<<10)}
	if err := store.StoreCertificateChain(nil, leaf, issuerOne); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreCertificateChain(nil, leaf, issuerTwo); err != nil {
		t.Fatal(err)
	}
	thumb := sha256.Sum256(leaf.Raw)
	if _, err := store.GetSLHProofCertificate(thumb, 256<<10); err == nil {
		t.Fatal("aggregate path resolution exceeded its read limit")
	}
	record, err := store.GetSLHProofCertificate(thumb, 512<<10)
	if err != nil || len(record.Chains) != 2 {
		t.Fatalf("two bounded historical paths unavailable: %v", err)
	}
	encoded, err := store.Get(slhProofCertificateTable, thumb[:])
	if err != nil {
		t.Fatal(err)
	}
	var directory slhProofCertificateDirectory
	if err := decodeSLHProofCertificateDirectory(encoded, &directory); err != nil {
		t.Fatal(err)
	}
	pathKey, err := base64.RawURLEncoding.Strict().DecodeString(directory.PathIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	pathBytes, err := store.Get(slhProofCertificatePathTable, pathKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(slhProofCertificatePathTable, pathKey, []byte("corrupted")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
		t.Fatal("altered issuer path was accepted")
	}
	if err := store.Set(slhProofCertificatePathTable, pathKey, pathBytes); err != nil {
		t.Fatal(err)
	}
	if err := store.Del(slhProofCertificatePathTable, pathKey); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
		t.Fatal("missing issuer path was accepted")
	}
	if err := store.Set(slhProofCertificatePathTable, pathKey, pathBytes); err != nil {
		t.Fatal(err)
	}
	directory.PathIDs[1] = directory.PathIDs[0]
	ambiguous, err := json.Marshal(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(slhProofCertificateTable, thumb[:], ambiguous); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
		t.Fatal("duplicate path reference was accepted")
	}
}

func TestSLHProofCertificateResolutionIndependentOfHTTPBody(t *testing.T) {
	opened, err := New(&Config{
		Type:       "bbolt",
		DataSource: filepath.Join(t.TempDir(), "resolution.db"),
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
	leaf := &x509.Certificate{Raw: []byte("resolution leaf"), SerialNumber: big.NewInt(93)}
	first := &x509.Certificate{Raw: bytes.Repeat([]byte{0x51}, 320<<10)}
	second := &x509.Certificate{Raw: bytes.Repeat([]byte{0x52}, 320<<10)}
	if err := store.StoreCertificateChain(nil, leaf, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreCertificateChain(nil, leaf, second); err != nil {
		t.Fatalf("a second issuer path was blocked by the read limit: %v", err)
	}
	thumb := sha256.Sum256(leaf.Raw)
	const bodyLimit = int64(768 << 10)
	const resolutionLimit = int64(1 << 20)
	if _, err := store.GetSLHProofCertificate(thumb, bodyLimit); err == nil {
		t.Fatal("historical paths exceeded the HTTP body size but resolved")
	}
	record, err := store.GetSLHProofCertificate(thumb, resolutionLimit)
	if err != nil || len(record.Chains) != 2 {
		t.Fatalf("separate resolution limit did not preserve both paths: %v", err)
	}
	if err := store.StoreCertificateChain(nil, leaf, second); err != nil {
		t.Fatalf("deduplicated path write failed: %v", err)
	}
	record, err = store.GetSLHProofCertificate(thumb, resolutionLimit)
	if err != nil || len(record.Chains) != 2 {
		t.Fatalf("deduplicated paths changed: %v", err)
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
	path := filepath.Join(t.TempDir(), "issued.db")
	configuration := &Config{Type: "bbolt", DataSource: path}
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
}
