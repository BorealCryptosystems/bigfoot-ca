// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func validatePolicy(data []byte) error {
	if !bytes.HasPrefix(data, []byte("policy:")) {
		return ErrState
	}
	return nil
}

func TestBootstrapRollbackAndInterruptedUpdate(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.db")
	anchor := filepath.Join(dir, "anchor.db")
	store, err := Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Snapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("unbootstrapped trust accepted: %v", err)
	}
	first := []byte("policy:first")
	if err := store.Bootstrap(1, sha256.Sum256(first), first,
		validatePolicy); err != nil {
		t.Fatal(err)
	}
	if err := store.Bootstrap(1, sha256.Sum256(first), first,
		validatePolicy); !errors.Is(err, ErrState) {
		t.Fatalf("second bootstrap accepted: %v", err)
	}
	second := []byte("policy:second")
	if err := store.ApplyAuthenticated(2, second, validatePolicy); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyAuthenticated(1, first, validatePolicy); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback accepted: %v", err)
	}
	if err := store.ApplyAuthenticated(2, first, validatePolicy); !errors.Is(err, ErrRollback) {
		t.Fatalf("same-version substitution accepted: %v", err)
	}
	third := []byte("policy:third")
	pending := Snapshot{Version: 3, Digest: sha256.Sum256(third),
		Payload: third}
	if err := writeRecord(store.anchor, pending, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("incomplete update exposed: %v", err)
	}
	if err := store.ApplyAuthenticated(2, second, validatePolicy); !errors.Is(err, ErrRollback) {
		t.Fatalf("old version repaired pending update: %v", err)
	}
	if err := store.ApplyAuthenticated(3, third, validatePolicy); err != nil {
		t.Fatal(err)
	}
	got, err := store.Snapshot()
	if err != nil || got.Version != 3 || !bytes.Equal(got.Payload, third) {
		t.Fatalf("replayed update: %+v, %v", got, err)
	}
	got.Payload[0] ^= 1
	other, err := store.Snapshot()
	if err != nil || !bytes.Equal(other.Payload, third) {
		t.Fatal("snapshot returned mutable store buffer")
	}
}

func TestTrustRestorationDomains(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.db")
	anchor := filepath.Join(dir, "anchor.db")
	store, err := Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	first := []byte("policy:first")
	if err := store.Bootstrap(1, sha256.Sum256(first), first,
		validatePolicy); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	oldConfig, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	oldAnchor, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	second := []byte("policy:second")
	store, err = Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyAuthenticated(2, second, validatePolicy); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, oldConfig, 0600); err != nil {
		t.Fatal(err)
	}
	store, err = Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("restored config accepted: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(anchor); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(config, anchor, "ca/1", 1024); !errors.Is(err, ErrState) {
		t.Fatalf("lost anchor accepted: %v", err)
	}
	// A joint rollback is indistinguishable from a genuine old state if both
	// restoration domains are replaced together. Its risk requires a human
	// decision before this update flow can be activated.
	if err := os.WriteFile(anchor, oldAnchor, 0600); err != nil {
		t.Fatal(err)
	}
	joint, err := Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer joint.Close()
	if snapshot, err := joint.Snapshot(); err != nil ||
		snapshot.Version != 1 {
		t.Fatalf("joint restoration observation: %+v, %v", snapshot, err)
	}
}

func TestCheckpointContinuityAndRestoration(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.db")
	anchor := filepath.Join(dir, "anchor.db")
	store, err := Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte("policy:checkpoint")
	if err := store.Bootstrap(1, sha256.Sum256(policy), policy,
		validatePolicy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.Checkpoint(); err != nil || found {
		t.Fatalf("unexpected initial checkpoint: %v, %v", found, err)
	}
	entries := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	tree, err := merkle.NewTree(entries, 3)
	if err != nil {
		t.Fatal(err)
	}
	first := Checkpoint{Size: 1, Root: merkle.LeafHash(entries[0])}
	if err := store.AdvanceCheckpoint(first, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	oldConfig, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	oldAnchor, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	store, err = Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := tree.ConsistencyProof(0, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	third := Checkpoint{Size: 3, Root: tree.Root()}
	if err := store.AdvanceCheckpoint(third, nil); !errors.Is(err, ErrRollback) {
		t.Fatalf("advance without consistency accepted: %v", err)
	}
	if err := store.AdvanceCheckpoint(third, proof); err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceCheckpoint(first, nil); !errors.Is(err, ErrRollback) {
		t.Fatalf("old tree accepted: %v", err)
	}
	wrong := third
	wrong.Root[0] ^= 1
	if err := store.AdvanceCheckpoint(wrong, nil); !errors.Is(err, ErrRollback) {
		t.Fatalf("same-size fork accepted: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, oldConfig, 0600); err != nil {
		t.Fatal(err)
	}
	store, err = Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("restored tree state accepted: %v", err)
	}
	if err := store.AdvanceCheckpoint(third, proof); err != nil {
		t.Fatalf("exact interrupted state replay: %v", err)
	}
	if _, err := store.Snapshot(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, oldConfig, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchor, oldAnchor, 0600); err != nil {
		t.Fatal(err)
	}
	joint, err := Open(config, anchor, "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer joint.Close()
	if state, found, err := joint.Checkpoint(); err != nil ||
		!found || state != first {
		t.Fatalf("joint tree rollback observation: %+v, %v, %v",
			state, found, err)
	}
}
