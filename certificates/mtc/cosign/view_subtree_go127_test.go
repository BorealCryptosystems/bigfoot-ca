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

func TestCASubtreeRequiresConfirmedGuardAfterRestart(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 1)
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
	tree, err := merkle.NewTree([][]byte{[]byte("one"), []byte("two")}, 2)
	if err != nil {
		t.Fatal(err)
	}
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 2, Root: tree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardStore.Reserve(id, candidate, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := view.SignCheckpoint(context.Background(), id, candidate, nil, 42); err != nil {
		t.Fatal(err)
	}
	hash, err := tree.SubtreeHash(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := tree.ConsistencyProof(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := view.SignSubtree(context.Background(), 1, 2, hash, proof); err == nil {
		t.Fatal("CA subtree signed before guard confirmation")
	}
	if err := guardStore.Confirm(id); err != nil {
		t.Fatal(err)
	}
	if _, err := view.SignSubtree(context.Background(), 1, 2, merkle.EmptyHash(), proof); err == nil {
		t.Fatal("CA signed substituted subtree")
	}
	signed, err := view.SignSubtree(context.Background(), 1, 2, hash, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.Public(), signed, origin, 1, 2, hash); err != nil {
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
	replayed, err := view.SignSubtree(context.Background(), 1, 2, hash, proof)
	if err != nil || Verify(signer.Public(), replayed, origin, 1, 2, hash) != nil {
		t.Fatalf("subtree after restart: %v, %v", replayed, err)
	}
}
