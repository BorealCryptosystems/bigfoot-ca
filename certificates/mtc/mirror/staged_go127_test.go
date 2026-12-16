// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package mirror

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestStagedMirrorPackagesSurviveRestart(t *testing.T) {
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
	entries := make([][]byte, 300)
	for i := range entries {
		entries[i], err = merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: []byte{byte(i >> 8), byte(i)},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	tree, err := merkle.NewTree(entries, 300)
	if err != nil {
		t.Fatal(err)
	}
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 300, Root: tree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	caSignature, err := caSigner.Sign(origin, 42, 0, 300, tree.Root())
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "mirror-log.db")
	statePath := filepath.Join(dir, "mirror-state.db")
	replica, err := Open(logPath, statePath, origin, caName,
		caSigner.Public(), mirrorSigner, 300, 300)
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.StageCheckpoint(candidate, nil, caSignature); err != nil {
		t.Fatal(err)
	}
	firstProof, err := tree.ConsistencyProof(0, 256, 300)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([][]byte(nil), entries[:256]...)
	bad[0], err = merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("bad")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := replica.AddPackage(300, 0, bad, firstProof); err == nil {
		t.Fatal("accepted substituted package")
	}
	if _, next, complete, err := replica.AddPackage(300, 0, entries[:256], firstProof); err != nil || complete || next != 256 {
		t.Fatalf("first package: next=%d complete=%v err=%v", next, complete, err)
	}
	if _, err := replica.EntryBundle(0, 256); err == nil {
		t.Fatal("pending entries became readable before cosignature")
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}
	replica, err = Open(logPath, statePath, origin, caName,
		caSigner.Public(), mirrorSigner, 300, 300)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	if pending, next, found, err := replica.Pending(); err != nil ||
		!found || pending != candidate || next != 256 {
		t.Fatalf("pending after restart: %v %d %v %v", pending, next, found, err)
	}
	secondProof, err := tree.ConsistencyProof(256, 300, 300)
	if err != nil {
		t.Fatal(err)
	}
	signature, next, complete, err := replica.AddPackage(300, 256,
		entries[256:], secondProof)
	if err != nil || !complete || next != 300 {
		t.Fatalf("second package: next=%d complete=%v err=%v", next, complete, err)
	}
	if signature.Timestamp == 0 {
		t.Fatal("mirror checkpoint has no positive timestamp")
	}
	if err := cosign.Verify(mirrorSigner.Public(), signature, origin, 0, 300,
		tree.Root()); err != nil {
		t.Fatal(err)
	}
	note, err := replica.CheckpointNote()
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := cosign.ParseCheckpointNote(note, origin, caName, caSigner.Public())
	if err != nil || parsed != candidate.State {
		t.Fatalf("checkpoint note: %v, %v", parsed, err)
	}
	if tile, err := replica.Tile(0, 0, 256); err != nil || len(tile) != 256*32 {
		t.Fatalf("full hash tile: %d, %v", len(tile), err)
	}
	if tile, err := replica.Tile(0, 1, 44); err != nil || len(tile) != 44*32 {
		t.Fatalf("partial hash tile: %d, %v", len(tile), err)
	}
	if _, err := replica.Tile(0, 1, 43); err == nil {
		t.Fatal("served an unauthenticated partial tile width")
	}
	if bundle, err := replica.EntryBundle(1, 44); err != nil || len(bundle) == 0 {
		t.Fatalf("partial entry bundle: %d, %v", len(bundle), err)
	}
}
