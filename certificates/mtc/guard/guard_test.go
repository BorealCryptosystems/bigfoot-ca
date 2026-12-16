// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const testOrigin = "oid/1.3.6.1.4.1.32473.1.0.0"

func TestGuardContinuityAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	s, err := Open(path, testOrigin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	firstTree, err := merkle.NewTree([][]byte{[]byte("first")}, 3)
	if err != nil {
		t.Fatal(err)
	}
	first := checkpoint.Candidate{
		State:        checkpoint.State{Origin: testOrigin, Size: 1, Root: firstTree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	id1, err := first.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(id1, first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(id1, first, nil); err != nil {
		t.Fatalf("same reservation retry: %v", err)
	}
	wrongID := id1
	wrongID[0] ^= 1
	if _, err := s.Reserve(wrongID, first, nil); !errors.Is(err, checkpoint.ErrInvalid) {
		t.Fatalf("unbound request ID accepted: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, testOrigin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if found, ok, err := s.Lookup(id1); err != nil || !ok || found.Confirmed || found.Candidate != first {
		t.Fatalf("durable pending reservation: %v, %v, %v", found, ok, err)
	}
	if err := s.Confirm(id1); err != nil {
		t.Fatal(err)
	}
	secondTree, err := merkle.NewTree([][]byte{[]byte("first"), []byte("second")}, 3)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := secondTree.ConsistencyProof(0, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	second := checkpoint.Candidate{
		State:        checkpoint.State{Origin: testOrigin, Size: 2, Root: secondTree.Root()},
		PreviousSize: 1,
		PreviousRoot: first.Root,
	}
	id2, err := second.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(id2, second, []merkle.Hash{{}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("bad consistency proof: %v", err)
	}
	if _, err := s.Reserve(id2, second, proof); err != nil {
		t.Fatalf("valid continuation: %v", err)
	}
	thirdTree, err := merkle.NewTree([][]byte{[]byte("first"), []byte("second"), []byte("third")}, 3)
	if err != nil {
		t.Fatal(err)
	}
	thirdProof, err := thirdTree.ConsistencyProof(0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	third := checkpoint.Candidate{
		State:        checkpoint.State{Origin: testOrigin, Size: 3, Root: thirdTree.Root()},
		PreviousSize: 2,
		PreviousRoot: second.Root,
	}
	id3, err := third.ID()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(id2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(id3, third, thirdProof); !errors.Is(err, ErrCapacity) {
		t.Fatalf("new reservation at capacity: %v", err)
	}
	if found, ok, err := s.Lookup(id2); err != nil || !ok || !found.Confirmed {
		t.Fatalf("lookup at capacity: %v, %v, %v", found, ok, err)
	}
}

func TestGuardRejectsWrongOrigin(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "guard.db"), testOrigin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var id [32]byte
	id[0] = 1
	_, err = s.Reserve(id, checkpoint.Candidate{
		State:        checkpoint.State{Origin: "oid/other", Size: 1, Root: merkle.LeafHash([]byte("x"))},
		PreviousRoot: merkle.EmptyHash(),
	}, nil)
	if !errors.Is(err, checkpoint.ErrInvalid) {
		t.Fatalf("wrong origin: %v", err)
	}
}
