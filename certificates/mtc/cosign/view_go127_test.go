// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cosign

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type localGuardReader struct{ store *guard.Store }

func (g localGuardReader) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func TestViewRequiresGuardAndPersistsSignature(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner("oid/1.3.6.1.4.1.32473.1", key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "view.db")
	view, err := OpenView(path, origin, signer, localGuardReader{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	tree, err := merkle.NewTree([][]byte{[]byte("entry")}, 2)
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
	if _, err := view.SignCheckpoint(context.Background(), id, candidate, nil, 42); err == nil {
		t.Fatal("signed without guard reservation")
	}
	if _, err := guardStore.Reserve(id, candidate, nil); err != nil {
		t.Fatal(err)
	}
	signed, err := view.SignCheckpoint(context.Background(), id, candidate, nil, 42)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.Public(), signed, origin, 0, 1, tree.Root()); err != nil {
		t.Fatal(err)
	}
	if err := view.Close(); err != nil {
		t.Fatal(err)
	}
	view, err = OpenView(path, origin, signer, localGuardReader{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replayed, err := view.SignCheckpoint(context.Background(), id, candidate, nil, 99)
	if err != nil || replayed.Timestamp != signed.Timestamp ||
		string(replayed.Bytes) != string(signed.Bytes) {
		t.Fatalf("signed result after restart: %v, %v", replayed, err)
	}
	wrong := candidate
	wrong.Root = merkle.EmptyHash()
	if _, err := view.SignCheckpoint(context.Background(), id, wrong, nil, 42); err == nil {
		t.Fatal("divergent checkpoint signed")
	}
}
