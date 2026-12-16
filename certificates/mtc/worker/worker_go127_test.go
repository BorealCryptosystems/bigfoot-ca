// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package worker

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type localGuard struct{ store *guard.Store }

func (g localGuard) Reserve(_ context.Context, id [32]byte, c checkpoint.Candidate,
	proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, c, proof)
}
func (g localGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}
func (g localGuard) Latest(_ context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}
func (g localGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type localMirror struct{ replica *mirror.Replica }

func (m localMirror) State(_ context.Context) (checkpoint.State, error) {
	return m.replica.State()
}
func (m localMirror) Apply(_ context.Context, c checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, sig cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(c, records, proof, sig)
}
func (m localMirror) LatestSignature(_ context.Context) (checkpoint.State, cosign.Signature, bool, error) {
	return m.replica.LatestSignature()
}

func TestWorkerCycleAndRollbackRefusal(t *testing.T) {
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
	journal, err := ledger.Open(filepath.Join(dir, "ca-log.db"), origin, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "ca-view.db"), origin, caSigner, localGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	w, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 2); !errors.Is(err, ErrDivergent) {
		t.Fatalf("second worker on same log accepted: %v", err)
	}
	w.now = func() time.Time { return time.Unix(42, 0) }
	for i := byte(1); i <= 3; i++ {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{i}})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = i
		if _, err := journal.Append(id, entry); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for _, want := range []uint64{2, 3} {
		progressed, err := w.Step(ctx)
		if err != nil || !progressed {
			t.Fatalf("step to %d: %v, %v", want, progressed, err)
		}
		published, err := journal.Published()
		if err != nil || published.Size != want {
			t.Fatalf("published %d: %v, %v", want, published, err)
		}
		mirrorState, err := replica.State()
		if err != nil || mirrorState != published {
			t.Fatalf("mirror %d: %v, %v", want, mirrorState, err)
		}
	}
	if progressed, err := w.Step(ctx); err != nil || progressed {
		t.Fatalf("idle worker: %v, %v", progressed, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := ledger.Open(filepath.Join(dir, "restored-old-log.db"), origin, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer rolledBack.Close()
	w, err = New(rolledBack, view, localGuard{guardStore}, localMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Step(ctx); !errors.Is(err, ErrDivergent) {
		t.Fatalf("rollback not detected: %v", err)
	}
}
