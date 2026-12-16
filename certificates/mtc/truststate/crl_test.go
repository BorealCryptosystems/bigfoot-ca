// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
)

func TestPublicCRLHighWaterAndInterruptedWrite(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "policy.db"),
		filepath.Join(dir, "anchor.db"), "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy := []byte("policy:public")
	digest := sha256.Sum256(policy)
	if err := store.Bootstrap(1, digest, policy, validatePolicy); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PublicSnapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("public policy without CRL accepted: %v", err)
	}
	first := CRLHighWater{
		PolicyVersion: 1, PolicyDigest: digest,
		Number: 0, DERHash: sha256.Sum256([]byte("crl-zero")),
	}
	if err := store.AdvancePublicCRL(first); err != nil {
		t.Fatal(err)
	}
	if snapshot, current, err := store.PublicSnapshot(); err != nil ||
		snapshot.Version != 1 || current != first {
		t.Fatalf("first CRL state: %v, %v, %v", snapshot, current, err)
	}
	changed := first
	changed.DERHash = sha256.Sum256([]byte("different-same-number"))
	if err := store.AdvancePublicCRL(changed); !errors.Is(err, ErrRollback) {
		t.Fatalf("same-number substitution accepted: %v", err)
	}
	second := first
	second.Number = 1
	second.DERHash = sha256.Sum256([]byte("crl-one"))
	if err := writeCRLHighWater(store.anchor, second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PublicSnapshot(); !errors.Is(err, ErrState) {
		t.Fatalf("partial CRL write accepted: %v", err)
	}
	if err := store.AdvancePublicCRL(first); !errors.Is(err, ErrRollback) {
		t.Fatalf("old CRL repaired ahead anchor: %v", err)
	}
	if err := store.AdvancePublicCRL(second); err != nil {
		t.Fatal(err)
	}
	third := second
	third.Number = 2
	third.DERHash = sha256.Sum256([]byte("crl-two"))
	if err := writeCRLHighWater(store.anchor, third); err != nil {
		t.Fatal(err)
	}
	fourth := third
	fourth.Number = 3
	fourth.DERHash = sha256.Sum256([]byte("crl-three"))
	if err := store.AdvancePublicCRL(fourth); err != nil {
		t.Fatalf("newer verified CRL could not complete partial write: %v", err)
	}
	if _, current, err := store.PublicSnapshot(); err != nil || current != fourth {
		t.Fatalf("completed high water: %v, %v", current, err)
	}
}
