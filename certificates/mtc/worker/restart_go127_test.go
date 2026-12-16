// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package worker

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestRestartAtPersistedBoundaries(t *testing.T) {
	for _, stage := range []struct {
		name string
		n    int
	}{
		{"append", 0},
		{"prepared", 1},
		{"guard-reserved", 2},
		{"ca-signed", 3},
		{"mirror-signed", 4},
		{"guard-confirmed", 5},
	} {
		t.Run(stage.name, func(t *testing.T) {
			dir := t.TempDir()
			origin := "oid/1.3.6.1.4.1.32473.1.0.0"
			caName := "oid/1.3.6.1.4.1.32473.1"
			caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				t.Fatal(err)
			}
			mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				t.Fatal(err)
			}
			caSigner, err := cosign.NewSigner(caName, caKey)
			if err != nil {
				t.Fatal(err)
			}
			mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
			if err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(dir, "ca-log.db")
			guardPath := filepath.Join(dir, "guard.db")
			viewPath := filepath.Join(dir, "ca-view.db")
			mirrorLogPath := filepath.Join(dir, "mirror-log.db")
			mirrorStatePath := filepath.Join(dir, "mirror-state.db")
			journal, err := ledger.Open(logPath, origin, 2)
			if err != nil {
				t.Fatal(err)
			}
			guardStore, err := guard.Open(guardPath, origin, 2)
			if err != nil {
				t.Fatal(err)
			}
			view, err := cosign.OpenView(viewPath, origin, caSigner, localGuard{guardStore})
			if err != nil {
				t.Fatal(err)
			}
			replica, err := mirror.Open(mirrorLogPath, mirrorStatePath,
				origin, caName, caSigner.Public(), mirrorSigner, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("entry")})
			if err != nil {
				t.Fatal(err)
			}
			var requestID [32]byte
			requestID[0] = 1
			if _, err := journal.Append(requestID, entry); err != nil {
				t.Fatal(err)
			}
			var prepared ledger.Prepared
			if stage.n >= 1 {
				var found bool
				prepared, found, err = journal.Prepare(2)
				if err != nil || !found {
					t.Fatalf("prepare: %v, %v", found, err)
				}
			}
			if stage.n >= 2 {
				if _, err := guardStore.Reserve(prepared.ID, prepared.Candidate, nil); err != nil {
					t.Fatal(err)
				}
			}
			var caSignature cosign.Signature
			if stage.n >= 3 {
				caSignature, err = view.SignCheckpoint(context.Background(), prepared.ID, prepared.Candidate, nil, 42)
				if err != nil {
					t.Fatal(err)
				}
			}
			if stage.n >= 4 {
				records, err := journal.MirrorRecords(0, 1, 2)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := replica.Apply(prepared.Candidate, records, nil, caSignature); err != nil {
					t.Fatal(err)
				}
			}
			if stage.n >= 5 {
				if err := guardStore.Confirm(prepared.ID); err != nil {
					t.Fatal(err)
				}
			}
			for _, closeOne := range []func() error{view.Close, replica.Close, guardStore.Close, journal.Close} {
				if err := closeOne(); err != nil {
					t.Fatal(err)
				}
			}
			journal, err = ledger.Open(logPath, origin, 2)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			guardStore, err = guard.Open(guardPath, origin, 2)
			if err != nil {
				t.Fatal(err)
			}
			defer guardStore.Close()
			view, err = cosign.OpenView(viewPath, origin, caSigner, localGuard{guardStore})
			if err != nil {
				t.Fatal(err)
			}
			defer view.Close()
			replica, err = mirror.Open(mirrorLogPath, mirrorStatePath,
				origin, caName, caSigner.Public(), mirrorSigner, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			defer replica.Close()
			w, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
				caSigner.Public(), mirrorSigner.Public(), 2)
			if err != nil {
				t.Fatal(err)
			}
			progressed, err := w.Step(context.Background())
			if err != nil || !progressed {
				t.Fatalf("resume at %s: %v, %v", stage.name, progressed, err)
			}
			published, err := journal.Published()
			if err != nil || published.Size != 1 {
				t.Fatalf("published at %s: %v, %v", stage.name, published, err)
			}
			latest, found, err := guardStore.Latest()
			if err != nil || !found || !latest.Confirmed ||
				latest.Candidate.State != (checkpoint.State{Origin: origin, Size: 1, Root: published.Root}) {
				t.Fatalf("guard at %s: %v, %v, %v", stage.name, latest, found, err)
			}
		})
	}
}
