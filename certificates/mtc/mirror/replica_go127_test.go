// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package mirror

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type localGuardReader struct{ store *guard.Store }

func (g localGuardReader) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func TestReplicaKeepsEntriesBeforeCosigning(t *testing.T) {
	dir := t.TempDir()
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
	sharedSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", caKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "shared-log.db"),
		filepath.Join(dir, "shared-state.db"), origin, caName,
		caSigner.Public(), sharedSigner, 2, 2); err == nil {
		t.Fatal("same key accepted for CA and mirror")
	}
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "ca-view.db"), origin, caSigner, localGuardReader{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	logPath := filepath.Join(dir, "mirror-log.db")
	statePath := filepath.Join(dir, "mirror-state.db")
	replica, err := Open(logPath, statePath, origin, caName, caSigner.Public(), mirrorSigner, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	if err != nil {
		t.Fatal(err)
	}
	tree, err := merkle.NewTree([][]byte{entry}, 2)
	if err != nil {
		t.Fatal(err)
	}
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 1, Root: tree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardStore.Reserve(id, candidate, nil); err != nil {
		t.Fatal(err)
	}
	caSignature, err := view.SignCheckpoint(context.Background(), id, candidate, nil, 42)
	if err != nil {
		t.Fatal(err)
	}
	var requestID [32]byte
	requestID[0] = 3
	record := ledger.Record{RequestID: requestID, Wire: entry}
	wrong := record
	wrong.Wire, err = merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("substitute")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replica.Apply(candidate, []ledger.Record{wrong}, nil, caSignature); err == nil {
		t.Fatal("mirror accepted substituted entry")
	}
	if state, err := replica.State(); err != nil || state.Size != 0 {
		t.Fatalf("mirror advanced after refused entry: %v, %v", state, err)
	}
	var group sync.WaitGroup
	type result struct {
		signature cosign.Signature
		err       error
	}
	results := make(chan result, 8)
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			signature, applyErr := replica.Apply(candidate, []ledger.Record{record}, nil, caSignature)
			results <- result{signature: signature, err: applyErr}
		}()
	}
	group.Wait()
	close(results)
	var mirrorSignature cosign.Signature
	for got := range results {
		if got.err != nil {
			t.Fatal(got.err)
		}
		if mirrorSignature.Bytes == nil {
			mirrorSignature = got.signature
		} else if string(got.signature.Bytes) != string(mirrorSignature.Bytes) {
			t.Fatal("concurrent calls produced distinct checkpoint signatures")
		}
	}
	if mirrorSignature.Timestamp == 0 {
		t.Fatal("mirror checkpoint has no positive timestamp")
	}
	if err := cosign.Verify(mirrorSigner.Public(), mirrorSignature, origin, 0, 1, tree.Root()); err != nil {
		t.Fatal(err)
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}
	replica, err = Open(logPath, statePath, origin, caName, caSigner.Public(), mirrorSigner, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	replayed, err := replica.Apply(candidate, []ledger.Record{record}, nil, caSignature)
	if err != nil || replayed.Timestamp != mirrorSignature.Timestamp ||
		string(replayed.Bytes) != string(mirrorSignature.Bytes) {
		t.Fatalf("mirror retry after restart: %v, %v", replayed, err)
	}
	wrongID := record
	wrongID.RequestID[0]++
	if _, err := replica.Apply(candidate, []ledger.Record{wrongID}, nil, caSignature); err == nil {
		t.Fatal("mirror accepted substituted request on retry")
	}
}
