// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

func TestSQLContinuityIntentSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.db")
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	journal, err := Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	initial, pending, err := journal.SQLContinuity()
	if err != nil || pending != nil || initial != initialSQLContinuity() {
		t.Fatalf("initial continuity: %+v, %v, %v", initial, pending, err)
	}
	next := initial
	next.Sequence++
	next.OwnerGeneration++
	intent := SQLMutationIntent{
		Kind: "owner", ObjectID: origin,
		PayloadDigest: sha256.Sum256([]byte("owner generation 1")),
		Before:        initial, After: next,
	}
	if err := journal.BeginSQLMutation(intent); err != nil {
		t.Fatal(err)
	}
	if err := journal.BeginSQLMutation(intent); err == nil {
		t.Fatal("accepted a second transition over a pending intent")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err = Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	confirmed, pending, err := journal.SQLContinuity()
	if err != nil || confirmed != initial || pending == nil || *pending != intent {
		t.Fatalf("reopened intention: %+v, %+v, %v", confirmed, pending, err)
	}
	wrong := intent
	wrong.PayloadDigest = sha256.Sum256([]byte("different"))
	if err := journal.ConfirmSQLMutation(wrong); err == nil {
		t.Fatal("confirmed a different SQL result")
	}
	if err := journal.ConfirmSQLMutation(intent); err != nil {
		t.Fatal(err)
	}
	confirmed, pending, err = journal.SQLContinuity()
	if err != nil || confirmed != next || pending != nil {
		t.Fatalf("confirmed continuity: %+v, %+v, %v", confirmed, pending, err)
	}
}
