// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
)

// The wrapper uses a real bbolt store while exercising the unqualified
// backend branch. It does not claim that a SQL driver has been qualified.
type unqualifiedCRLBackend struct{ database.DB }

func crlTestConfig(t *testing.T, driver string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crl")
	if driver == "bbolt" {
		path += ".db"
	}
	return &Config{Type: driver, DataSource: path}
}

func openCRLTestDB(t *testing.T, config *Config) *DB {
	t.Helper()
	opened, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return opened.(*DB)
}

func TestCRLWriterOwnerPersistsAcrossRestart(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			config := crlTestConfig(t, driver)
			store := openCRLTestDB(t, config)
			mtc := &CertificateRevocationListInfo{Number: 1, DER: []byte{1}}
			if err := store.StoreMTCCRL(mtc, "ca.example.0.1"); err != nil {
				t.Fatal(err)
			}
			if err := store.StoreCRL(&CertificateRevocationListInfo{
				Number: 2, DER: []byte{2},
			}); !errors.Is(err, ErrCRLOwnerConflict) {
				t.Fatalf("classic writer replaced MTC CRL: %v", err)
			}
			if err := store.StoreMTCCRL(&CertificateRevocationListInfo{
				Number: 2, DER: []byte{2},
			}, "other.example.0.1"); !errors.Is(err, ErrCRLOwnerConflict) {
				t.Fatalf("other MTC issuer replaced CRL: %v", err)
			}
			if err := store.StoreMTCCRL(&CertificateRevocationListInfo{
				Number: 1, DER: []byte{2},
			}, "ca.example.0.1"); !errors.Is(err, ErrCRLConcurrentWrite) {
				t.Fatalf("MTC CRL number did not advance: %v", err)
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			store = openCRLTestDB(t, config)
			defer store.Shutdown()
			if err := store.StoreCRL(&CertificateRevocationListInfo{
				Number: 2, DER: []byte{2},
			}); !errors.Is(err, ErrCRLOwnerConflict) {
				t.Fatalf("restart lost MTC owner: %v", err)
			}
			if err := store.StoreMTCCRL(&CertificateRevocationListInfo{
				Number: 2, DER: []byte{2},
			}, "ca.example.0.1"); err != nil {
				t.Fatal(err)
			}
			stored, err := store.GetCRL()
			if err != nil || stored.Number != 2 || len(stored.DER) != 1 ||
				stored.DER[0] != 2 {
				t.Fatalf("MTC CRL changed after restart: %+v, %v", stored, err)
			}
		})
	}
}

func TestLegacyCRLRemainsClassic(t *testing.T) {
	config := crlTestConfig(t, "bbolt")
	store := openCRLTestDB(t, config)
	defer store.Shutdown()
	legacy, err := json.Marshal(&CertificateRevocationListInfo{
		Number: 1, DER: []byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(crlTable, crlKey, legacy); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreMTCCRL(&CertificateRevocationListInfo{
		Number: 2, DER: []byte{2},
	}, "ca.example.0.1"); !errors.Is(err, ErrCRLOwnerConflict) {
		t.Fatalf("MTC writer took over legacy CRL: %v", err)
	}
	if err := store.StoreCRL(&CertificateRevocationListInfo{
		Number: 2, DER: []byte{2},
	}); err != nil {
		t.Fatal(err)
	}
	stored, _, err := store.readOwnedCRL()
	if err != nil || stored.Writer != classicCRLWriter {
		t.Fatalf("legacy CRL was not marked classic: %+v, %v", stored, err)
	}
	if err := store.Set(crlTable, crlKey, []byte(`{"writer":"unknown"}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreCRL(&CertificateRevocationListInfo{
		Number: 3, DER: []byte{3},
	}); !errors.Is(err, errInvalidCRLRecord) {
		t.Fatalf("unknown owner was overwritten: %v", err)
	}
}

func TestUnqualifiedCRLBackendKeepsClassicWrite(t *testing.T) {
	store := openCRLTestDB(t, crlTestConfig(t, "bbolt"))
	defer store.Shutdown()
	wrapped := &DB{DB: unqualifiedCRLBackend{DB: store.DB}}
	if err := wrapped.StoreMTCCRL(&CertificateRevocationListInfo{
		Number: 1, DER: []byte{1},
	}, "ca.example.0.1"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("unqualified backend accepted MTC writer: %v", err)
	}
	if err := wrapped.StoreCRL(&CertificateRevocationListInfo{
		Number: 2, DER: []byte{2},
	}); err != nil {
		t.Fatalf("unqualified backend refused classic writer: %v", err)
	}
	classic, _, err := wrapped.readOwnedCRL()
	if err != nil || classic.Writer != "" || classic.Number != 2 {
		t.Fatalf("classic writer did not retain the legacy format: %+v, %v",
			classic, err)
	}
	imported, err := json.Marshal(persistedCRL{
		CertificateRevocationListInfo: CertificateRevocationListInfo{
			Number: 3, DER: []byte{3},
		},
		Writer: "mtc:ca.example.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(crlTable, crlKey, imported); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.StoreCRL(&CertificateRevocationListInfo{
		Number: 4, DER: []byte{4},
	}); !errors.Is(err, ErrCRLOwnerConflict) {
		t.Fatalf("classic writer replaced imported MTC CRL: %v", err)
	}
	retained, _, err := wrapped.readOwnedCRL()
	if err != nil || retained.Number != 3 ||
		retained.Writer != "mtc:ca.example.0.1" {
		t.Fatalf("imported MTC CRL was altered: %+v, %v", retained, err)
	}
}

func TestConcurrentCRLWritersDoNotSwapOwners(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCRLTestDB(t, crlTestConfig(t, driver))
			defer store.Shutdown()
			start := make(chan struct{})
			type writeResult struct {
				writer string
				err    error
			}
			results := make(chan writeResult, 2)
			var group sync.WaitGroup
			group.Add(2)
			go func() {
				defer group.Done()
				<-start
				err := store.StoreCRL(&CertificateRevocationListInfo{
					Number: 1, DER: []byte{1},
				})
				results <- writeResult{writer: classicCRLWriter, err: err}
			}()
			go func() {
				defer group.Done()
				<-start
				err := store.StoreMTCCRL(&CertificateRevocationListInfo{
					Number: 1, DER: []byte{2},
				}, "ca.example.0.1")
				results <- writeResult{writer: "mtc:ca.example.0.1", err: err}
			}()
			close(start)
			group.Wait()
			close(results)
			succeeded := 0
			winningWriter := ""
			for result := range results {
				if result.err == nil {
					succeeded++
					winningWriter = result.writer
				}
			}
			if succeeded != 1 {
				t.Fatalf("expected one writer, got %d", succeeded)
			}
			record, _, err := store.readOwnedCRL()
			if err != nil || record.Writer != winningWriter {
				t.Fatalf("winning owner mismatch: %+v, winner %s, error %v",
					record, winningWriter, err)
			}
		})
	}
}

func TestCRLOwnerAcrossProcess(t *testing.T) {
	if childPath := os.Getenv("BIGFOOT_TEST_CRL_OWNERSHIP_CHILD"); childPath != "" {
		opened, err := New(&Config{Type: "bbolt", DataSource: childPath})
		if err != nil {
			os.Exit(21)
		}
		store := opened.(*DB)
		if err := store.StoreMTCCRL(&CertificateRevocationListInfo{
			Number: 1, DER: []byte{1},
		}, "ca.example.0.1"); err != nil {
			os.Exit(22)
		}
		os.Exit(17) // Abrupt exit, without the database's normal close path.
	}
	path := filepath.Join(t.TempDir(), "process.db")
	command := exec.Command(os.Args[0], "-test.run=^TestCRLOwnerAcrossProcess$")
	command.Env = append(os.Environ(), "BIGFOOT_TEST_CRL_OWNERSHIP_CHILD="+path)
	if err := command.Run(); err == nil {
		t.Fatal("child did not exit abruptly")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 17 {
		t.Fatalf("child did not persist MTC owner: %v", err)
	}
	store := openCRLTestDB(t, &Config{Type: "bbolt", DataSource: path})
	defer store.Shutdown()
	if err := store.StoreCRL(&CertificateRevocationListInfo{
		Number: 2, DER: []byte{2},
	}); !errors.Is(err, ErrCRLOwnerConflict) {
		t.Fatalf("second process replaced MTC CRL: %v", err)
	}
}
