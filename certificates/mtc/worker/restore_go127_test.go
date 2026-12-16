// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type restoreSet struct {
	journal *ledger.Journal
	view    *cosign.View
	guard   *guard.Store
	mirror  *mirror.Replica
	worker  *Worker
}

func (s *restoreSet) close() error {
	for _, closeOne := range []func() error{
		s.journal.Close, s.view.Close, s.guard.Close, s.mirror.Close,
	} {
		if err := closeOne(); err != nil {
			return err
		}
	}
	return nil
}

func TestRestoredDomainsRefuseEveryPartialRollback(t *testing.T) {
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	open := func(dir string) *restoreSet {
		t.Helper()
		journal, err := ledger.Open(filepath.Join(dir, "journal.db"), origin, 2)
		if err != nil {
			t.Fatal(err)
		}
		guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 2)
		if err != nil {
			t.Fatal(err)
		}
		view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
			caSigner, localGuard{guardStore})
		if err != nil {
			t.Fatal(err)
		}
		replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
			filepath.Join(dir, "mirror-state.db"), origin, caName,
			caSigner.Public(), mirrorSigner, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		w, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
			caSigner.Public(), mirrorSigner.Public(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return &restoreSet{journal: journal, view: view,
			guard: guardStore, mirror: replica, worker: w}
	}
	appendAndPublish := func(set *restoreSet, number byte) {
		t.Helper()
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: []byte{number},
		})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = number
		if _, err := set.journal.Append(id, entry); err != nil {
			t.Fatal(err)
		}
		if advanced, err := set.worker.Step(context.Background()); err != nil || !advanced {
			t.Fatalf("publish %d: %v, %v", number, advanced, err)
		}
	}
	mainDir := t.TempDir()
	set := open(mainDir)
	appendAndPublish(set, 1)
	if err := set.close(); err != nil {
		t.Fatal(err)
	}
	files := []string{"journal.db", "view.db", "guard.db", "mirror-log.db", "mirror-state.db"}
	snapshot := func() map[string][]byte {
		t.Helper()
		out := make(map[string][]byte)
		for _, name := range files {
			data, err := os.ReadFile(filepath.Join(mainDir, name))
			if err != nil {
				t.Fatal(err)
			}
			out[name] = data
		}
		return out
	}
	first := snapshot()
	set = open(mainDir)
	appendAndPublish(set, 2)
	if err := set.close(); err != nil {
		t.Fatal(err)
	}
	second := snapshot()
	for mask := 1; mask < 15; mask++ {
		t.Run(fmt.Sprintf("domains-%04b", mask), func(t *testing.T) {
			caseDir := t.TempDir()
			for index, name := range files {
				domain := index
				if index == 4 {
					domain = 3
				}
				data := second[name]
				if mask&(1<<domain) != 0 {
					data = first[name]
				}
				if err := os.WriteFile(filepath.Join(caseDir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			restored := open(caseDir)
			t.Cleanup(func() {
				if err := restored.close(); err != nil {
					t.Error(err)
				}
			})
			if _, err := restored.worker.Step(context.Background()); !errors.Is(err, ErrDivergent) {
				t.Fatalf("rollback accepted: %v", err)
			}
		})
	}
	for _, staleFile := range []string{"mirror-log.db", "mirror-state.db"} {
		t.Run("single-"+staleFile, func(t *testing.T) {
			caseDir := t.TempDir()
			for _, name := range files {
				data := second[name]
				if name == staleFile {
					data = first[name]
				}
				if err := os.WriteFile(filepath.Join(caseDir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			restored := open(caseDir)
			t.Cleanup(func() {
				if err := restored.close(); err != nil {
					t.Error(err)
				}
			})
			if _, err := restored.worker.Step(context.Background()); err == nil {
				t.Fatal("single mirror file rollback accepted")
			}
		})
	}
}
