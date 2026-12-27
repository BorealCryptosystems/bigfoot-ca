// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/ed25519"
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

	"github.com/smallstep/nosql/database"
)

func sameSerialTestCertificates(t *testing.T) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	create := func(name string) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		encoded, err := x509.CreateCertificate(rand.Reader, template, template,
			publicKey, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	return create("issued"), create("external")
}

func TestSLHProofIndexRequiresActivation(t *testing.T) {
	opened, err := New(&Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "inactive.db"),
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
	if _, err := store.List(slhProofCertificateTable); !database.IsErrNotFound(err) {
		t.Fatalf("proof table existed before activation: %v", err)
	}
	if err := store.StorePresentedLocalSLHProofCertificate("local",
		[]byte("leaf"), [][]byte{[]byte("issuer")}, 64, 128, 2); err == nil {
		t.Fatal("inactive proof index accepted a presented path")
	}
	if err := store.EnableSLHProofCertificateIndex(); err != nil {
		t.Fatal(err)
	}
}

func TestSLHProofFingerprintIsolatesIssuedAndPresentedPaths(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCertificateContractDB(t, driver)
			issued, external := sameSerialTestCertificates(t)
			if issued.SerialNumber.Cmp(external.SerialNumber) != 0 ||
				bytes.Equal(issued.Raw, external.Raw) {
				t.Fatal("fixture does not have distinct DER with the same serial")
			}
			issuerOne := &x509.Certificate{Raw: []byte("historical issuer")}
			issuerTwo := []byte("cross-signed issuer")
			if err := store.StoreCertificateChain(nil, issued, issuerOne); err != nil {
				t.Fatal(err)
			}
			otherLeaf := external.Raw
			if err := store.StorePresentedSLHProofCertificate("external-a",
				otherLeaf, [][]byte{issuerOne.Raw}, 1<<20, 1<<20, 2); err != nil {
				t.Fatal(err)
			}
			requireStoredCertificateBytes(t, store, "42", issued.Raw)
			issuedThumb := sha256.Sum256(issued.Raw)
			otherThumb := sha256.Sum256(otherLeaf)
			otherRecord, err := store.GetSLHProofCertificate(otherThumb, 1<<20)
			if err != nil || !bytes.Equal(otherRecord.LeafDER, otherLeaf) ||
				len(otherRecord.Chains) != 1 ||
				otherRecord.Chains[0].Origin != SLHProofExternalCertificate ||
				otherRecord.Chains[0].ProvisionerID != "external-a" {
				t.Fatalf("external fingerprint was not isolated: %v", err)
			}

			if err := store.StorePresentedLocalSLHProofCertificate("local-a",
				issued.Raw, [][]byte{issuerTwo}, 1<<20, 1<<20, 2); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"external-a", "external-b"} {
				if err := store.StorePresentedSLHProofCertificate(id,
					issued.Raw, [][]byte{issuerOne.Raw}, 1<<20, 1<<20, 2); err != nil {
					t.Fatal(err)
				}
			}
			record, err := store.GetSLHProofCertificate(issuedThumb, 1<<20)
			if err != nil || !bytes.Equal(record.LeafDER, issued.Raw) ||
				len(record.Chains) != 4 {
				t.Fatalf("issued fingerprint lost its paths: %v", err)
			}
			want := map[string]bool{
				"local//historical issuer":              true,
				"local/local-a/cross-signed issuer":     true,
				"external/external-a/historical issuer": true,
				"external/external-b/historical issuer": true,
			}
			for _, chain := range record.Chains {
				if len(chain.IssuerDER) != 1 {
					t.Fatal("issuer path has an unexpected length")
				}
				key := string(chain.Origin) + "/" + chain.ProvisionerID +
					"/" + string(chain.IssuerDER[0])
				if !want[key] {
					t.Fatalf("unexpected or duplicate path %q", key)
				}
				delete(want, key)
			}
			if len(want) != 0 {
				t.Fatalf("missing issuer paths: %v", want)
			}
			for _, input := range []struct {
				id, name           string
				certificate, chain int64
				count              int
			}{
				{"", "missing provisioner", 1 << 20, 1 << 20, 2},
				{"external-c", "leaf limit", 8, 1 << 20, 2},
				{"external-c", "chain limit", 1 << 20, 16, 2},
				{"external-c", "certificate count", 1 << 20, 1 << 20, 1},
			} {
				t.Run(input.name, func(t *testing.T) {
					if err := store.StorePresentedSLHProofCertificate(input.id,
						issued.Raw, [][]byte{issuerOne.Raw}, input.certificate,
						input.chain, input.count); err == nil {
						t.Fatal("invalid presented path was accepted")
					}
				})
			}
			record, err = store.GetSLHProofCertificate(issuedThumb, 1<<20)
			if err != nil || len(record.Chains) != 4 {
				t.Fatalf("rejected path changed the index: %v", err)
			}
			absent := sha256.Sum256([]byte("absent"))
			if _, err := store.GetSLHProofCertificate(absent, 1<<20); !database.IsErrNotFound(err) {
				t.Fatalf("unknown fingerprint resolved: %v", err)
			}
		})
	}
}

func TestSLHProofPresentedPathsRemainCompleteUnderConcurrency(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCertificateContractDB(t, driver)
			leaf := &x509.Certificate{
				Raw: []byte("concurrent leaf"), SerialNumber: big.NewInt(99),
			}
			initialIssuer := &x509.Certificate{Raw: []byte("initial issuer")}
			if err := store.StoreCertificateChain(nil, leaf, initialIssuer); err != nil {
				t.Fatal(err)
			}
			const writers = 32
			var group sync.WaitGroup
			failures := make(chan error, writers)
			for index := range writers {
				group.Add(1)
				go func() {
					defer group.Done()
					issuer := []byte(fmt.Sprintf("issuer %d", index))
					if err := store.StorePresentedLocalSLHProofCertificate("local-a",
						leaf.Raw, [][]byte{issuer}, 128, 256, 2); err != nil {
						failures <- err
					}
				}()
			}
			group.Wait()
			close(failures)
			for err := range failures {
				t.Errorf("presented path failed: %v", err)
			}
			thumb := sha256.Sum256(leaf.Raw)
			record, err := store.GetSLHProofCertificate(thumb, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if len(record.Chains) != writers+1 {
				t.Fatalf("concurrent paths: got %d, want %d", len(record.Chains), writers+1)
			}
			seen := make(map[string]bool, writers)
			for _, chain := range record.Chains {
				if len(chain.IssuerDER) != 1 || chain.Origin != SLHProofLocalCertificate {
					t.Fatal("concurrent path lost its origin or issuer")
				}
				if bytes.Equal(chain.IssuerDER[0], initialIssuer.Raw) {
					continue
				}
				if chain.ProvisionerID != "local-a" {
					t.Fatal("concurrent path lost its provisioner")
				}
				key := string(chain.IssuerDER[0])
				if seen[key] {
					t.Fatalf("duplicate concurrent path %q", key)
				}
				seen[key] = true
			}
			for index := range writers {
				if !seen[fmt.Sprintf("issuer %d", index)] {
					t.Fatalf("issuer %d was lost", index)
				}
			}
			requireStoredCertificateBytes(t, store, "99", leaf.Raw)
		})
	}
}

func TestSLHProofIndexRetainsLargeIssuedLeaf(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCertificateContractDB(t, driver)
			leaf := &x509.Certificate{
				Raw:          bytes.Repeat([]byte{0x5a}, 65<<10),
				SerialNumber: big.NewInt(43),
			}
			issuer := &x509.Certificate{Raw: []byte("issuer")}
			if err := store.StoreCertificateChain(nil, leaf, issuer); err != nil {
				t.Fatal(err)
			}
			thumb := sha256.Sum256(leaf.Raw)
			if _, err := store.GetSLHProofCertificate(thumb, 64<<10); err == nil {
				t.Fatal("record exceeded the smaller read budget")
			}
			record, err := store.GetSLHProofCertificate(thumb, 1<<20)
			if err != nil || !bytes.Equal(record.LeafDER, leaf.Raw) ||
				len(record.Chains) != 1 {
				t.Fatalf("large issued certificate was not preserved: %v", err)
			}
		})
	}
}

func TestSLHProofPathRecordsRejectCorruptionAndEnforceReadBudget(t *testing.T) {
	store := openCertificateContractDB(t, "bbolt")
	leaf := &x509.Certificate{
		Raw: bytes.Repeat([]byte{0x31}, 1024), SerialNumber: big.NewInt(91),
	}
	first := &x509.Certificate{Raw: bytes.Repeat([]byte{0x41}, 96<<10)}
	second := bytes.Repeat([]byte{0x42}, 96<<10)
	if err := store.StoreCertificateChain(nil, leaf, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StorePresentedLocalSLHProofCertificate("local-a",
		leaf.Raw, [][]byte{second}, 128<<10, 256<<10, 2); err != nil {
		t.Fatal(err)
	}
	thumb := sha256.Sum256(leaf.Raw)
	if _, err := store.GetSLHProofCertificate(thumb, 256<<10); err == nil {
		t.Fatal("aggregate record exceeded its read budget")
	}
	record, err := store.GetSLHProofCertificate(thumb, 512<<10)
	if err != nil || len(record.Chains) != 2 ||
		!bytes.Equal(record.Chains[0].IssuerDER[0], first.Raw) ||
		!bytes.Equal(record.Chains[1].IssuerDER[0], second) {
		t.Fatalf("bounded historical paths were not resolved: %v", err)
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
	t.Run("altered path", func(t *testing.T) {
		if err := store.Set(slhProofCertificatePathTable, pathKey, []byte("corrupted")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Set(slhProofCertificatePathTable, pathKey, pathBytes); err != nil {
				t.Error(err)
			}
		})
		if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
			t.Fatal("altered issuer path was accepted")
		}
	})
	t.Run("missing path", func(t *testing.T) {
		if err := store.Del(slhProofCertificatePathTable, pathKey); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Set(slhProofCertificatePathTable, pathKey, pathBytes); err != nil {
				t.Error(err)
			}
		})
		if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
			t.Fatal("missing issuer path was accepted")
		}
	})
	for _, scenario := range []struct {
		name   string
		change func(*slhProofCertificateDirectory)
	}{
		{"duplicate reference", func(d *slhProofCertificateDirectory) {
			d.PathIDs[1] = d.PathIDs[0]
		}},
		{"wrong leaf fingerprint", func(d *slhProofCertificateDirectory) {
			d.LeafDER = []byte("different leaf")
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var changed slhProofCertificateDirectory
			if err := decodeSLHProofCertificateDirectory(encoded, &changed); err != nil {
				t.Fatal(err)
			}
			scenario.change(&changed)
			bad, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(slhProofCertificateTable, thumb[:], bad); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Set(slhProofCertificateTable, thumb[:], encoded); err != nil {
					t.Error(err)
				}
			})
			if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
				t.Fatal("inconsistent directory was accepted")
			}
		})
	}
	t.Run("duplicate directory field", func(t *testing.T) {
		bad := append([]byte{}, encoded[:len(encoded)-1]...)
		bad = append(bad, []byte(`,"pathIDs":[]}`)...)
		if err := store.Set(slhProofCertificateTable, thumb[:], bad); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Set(slhProofCertificateTable, thumb[:], encoded); err != nil {
				t.Error(err)
			}
		})
		if _, err := store.GetSLHProofCertificate(thumb, 512<<10); err == nil {
			t.Fatal("duplicate directory field was accepted")
		}
	})
}

func TestSLHProofResolutionUsesSeparateReadBudget(t *testing.T) {
	store := openCertificateContractDB(t, "bbolt")
	leaf := &x509.Certificate{
		Raw: []byte("resolution leaf"), SerialNumber: big.NewInt(93),
	}
	first := &x509.Certificate{Raw: bytes.Repeat([]byte{0x51}, 320<<10)}
	second := bytes.Repeat([]byte{0x52}, 320<<10)
	if err := store.StoreCertificateChain(nil, leaf, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StorePresentedLocalSLHProofCertificate("local-a",
		leaf.Raw, [][]byte{second}, 512<<10, 768<<10, 2); err != nil {
		t.Fatalf("second issuer path was rejected during ingestion: %v", err)
	}
	thumb := sha256.Sum256(leaf.Raw)
	const bodyBudget = int64(768 << 10)
	const resolutionBudget = int64(1 << 20)
	if _, err := store.GetSLHProofCertificate(thumb, bodyBudget); err == nil {
		t.Fatal("aggregate path exceeded the smaller read budget")
	}
	record, err := store.GetSLHProofCertificate(thumb, resolutionBudget)
	if err != nil || len(record.Chains) != 2 {
		t.Fatalf("separate resolution budget lost a path: %v", err)
	}
	if err := store.StorePresentedLocalSLHProofCertificate("local-a",
		leaf.Raw, [][]byte{second}, 512<<10, 768<<10, 2); err != nil {
		t.Fatalf("idempotent presented path was rejected: %v", err)
	}
	record, err = store.GetSLHProofCertificate(thumb, resolutionBudget)
	if err != nil || len(record.Chains) != 2 {
		t.Fatalf("idempotent path changed the directory: %v", err)
	}
}
