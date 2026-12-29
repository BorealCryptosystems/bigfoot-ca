// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ledger

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestPublishedCheckpointDurabilityAndRefusals(t *testing.T) {
	directory := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	path := filepath.Join(directory, "journal.db")
	journal, err := Open(path, origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := journal.Close(); err != nil {
			t.Error(err)
		}
	}()
	guardStore, err := guard.Open(filepath.Join(directory, "guard.db"), origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := guardStore.Close(); err != nil {
			t.Error(err)
		}
	}()
	newSigner := func(name string) *cosign.Signer {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	ca := newSigner("oid/1.3.6.1.4.1.32473.1")
	mirror := newSigner("oid/1.3.6.1.4.1.32473.2")
	if empty, note, found, err := journal.PublishedCheckpoint(); err != nil ||
		found || empty.Size != 0 || len(note) != 0 {
		t.Fatalf("unpublished genesis: found=%t size=%d err=%v", found, empty.Size, err)
	}
	prepare := func(id byte) (Prepared, guard.Reservation, cosign.Signature, cosign.Signature) {
		t.Helper()
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{id}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := journal.Append([32]byte{id}, entry); err != nil {
			t.Fatal(err)
		}
		prepared, found, err := journal.Prepare(3)
		if err != nil || !found {
			t.Fatalf("prepare: found=%t err=%v", found, err)
		}
		proof, err := journal.ConsistencyProof(prepared.Candidate.PreviousSize, prepared.Candidate.Size)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guardStore.Reserve(prepared.ID, prepared.Candidate, proof); err != nil {
			t.Fatal(err)
		}
		caSignature, err := ca.Sign(origin, uint64(id), 0, prepared.Candidate.Size, prepared.Candidate.Root)
		if err != nil {
			t.Fatal(err)
		}
		mirrorSignature, err := mirror.Sign(origin, uint64(id), 0, prepared.Candidate.Size, prepared.Candidate.Root)
		if err != nil {
			t.Fatal(err)
		}
		if err := guardStore.Confirm(prepared.ID); err != nil {
			t.Fatal(err)
		}
		reservation, found, err := guardStore.Lookup(prepared.ID)
		if err != nil || !found || !reservation.Confirmed {
			t.Fatalf("reservation: found=%t err=%v", found, err)
		}
		return prepared, reservation, caSignature, mirrorSignature
	}
	first, reservation, caSignature, mirrorSignature := prepare(1)
	badSignature := mirrorSignature
	badSignature.Bytes = bytes.Clone(mirrorSignature.Bytes)
	badSignature.Bytes[0] ^= 1
	if err := journal.Publish(first, reservation, caSignature, badSignature,
		ca.Public(), mirror.Public()); err == nil {
		t.Fatal("invalid signature published")
	}
	if _, _, found, err := journal.PublishedCheckpoint(); err != nil || found {
		t.Fatalf("failed publication left a receipt: found=%t err=%v", found, err)
	}
	if err := journal.Publish(first, reservation, caSignature, mirrorSignature,
		ca.Public(), mirror.Public()); err != nil {
		t.Fatal(err)
	}
	state, original, found, err := journal.PublishedCheckpoint()
	if err != nil || !found || state != first.Candidate.State {
		t.Fatalf("published receipt: found=%t err=%v", found, err)
	}
	for _, signer := range []*cosign.Signer{ca, mirror} {
		parsed, signature, err := cosign.ParseCheckpointNote(original, origin, signer.PublicName(), signer.Public())
		if err != nil || parsed != state || signature.Timestamp != 1 {
			t.Fatalf("original signature changed: %v", err)
		}
	}
	original[0] ^= 1
	_, original, _, err = journal.PublishedCheckpoint()
	if err != nil || !bytes.HasPrefix(original, []byte(origin)) {
		t.Fatal("returned bytes aliased storage", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err = Open(path, origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	second, nextReservation, nextCA, nextMirror := prepare(2)
	current, retained, found, err := journal.PublishedCheckpoint()
	if err != nil || !found || current != state || !bytes.Equal(retained, original) {
		t.Fatalf("pending successor replaced publication: found=%t err=%v", found, err)
	}

	// Corrupt only the receipt through the actual nosql transaction interface.
	// The tree, committed head and pending successor remain unchanged.
	receipt, err := encodePublishedCheckpoint(first, caSignature, mirrorSignature, ca.Public(), mirror.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, {}, make([]byte, stateBytes),
		bytes.Repeat([]byte{1}, maxPublishedCheckpointBytes+1),
		append(encodeNoSQLPublished(second.Candidate.State), original...),
	} {
		err := journal.writeLimit(maxPublishedCheckpointBytes+1, func(tx database.WriteTransaction) error {
			if invalid == nil {
				return tx.Del(metaBucket, publishedCheckpointKey)
			}
			return tx.Set(metaBucket, publishedCheckpointKey, invalid)
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, found, err := journal.PublishedCheckpoint(); err == nil || found {
			t.Fatal("corrupt or absent publication receipt accepted")
		}
	}
	if err := journal.writeLimit(maxPublishedCheckpointBytes+1, func(tx database.WriteTransaction) error {
		return tx.Set(metaBucket, publishedCheckpointKey, receipt)
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Publish(second, nextReservation, nextCA, nextMirror,
		ca.Public(), mirror.Public()); err != nil {
		t.Fatal(err)
	}
	current, nextNote, found, err := journal.PublishedCheckpoint()
	if err != nil || !found || current != second.Candidate.State || bytes.Equal(nextNote, original) {
		t.Fatalf("successor not committed with its receipt: found=%t err=%v", found, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	_, closedErr := journal.State()
	if closedErr == nil {
		t.Fatal("closed store accepted a state read")
	}
	if _, _, _, err := journal.PublishedCheckpoint(); !errors.Is(err, closedErr) {
		t.Fatalf("closed store diagnostic lost: %v", err)
	}
}
