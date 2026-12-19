// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

var noSQLPublicSnapshotKey = []byte("public-snapshot")
var noSQLPublicReceiptKey = []byte("public-receipt")

func (j *NoSQLJournal) readNoSQLPublicSnapshot() (
	effect.PublicSnapshot, []byte, []byte, bool, error,
) {
	wire, found, err := j.readValue(noSQLPublicSnapshotKey,
		effect.MaxPublicSnapshotBytes)
	if err != nil {
		return effect.PublicSnapshot{}, nil, nil, false, err
	}
	if !found {
		_, hasReceipt, receiptErr := j.readValue(noSQLPublicReceiptKey,
			effect.MaxPublicSnapshotBytes)
		if receiptErr != nil || hasReceipt {
			return effect.PublicSnapshot{}, nil, nil, false,
				errors.Join(receiptErr, ErrCorrupt)
		}
		return effect.PublicSnapshot{}, nil, nil, false, nil
	}
	snapshot, err := effect.ParsePublicSnapshot(wire)
	if err != nil {
		return effect.PublicSnapshot{}, nil, nil, false, err
	}
	result, hasReceipt, err := j.readValue(noSQLPublicReceiptKey,
		effect.MaxPublicSnapshotBytes)
	if err != nil || !hasReceipt {
		return effect.PublicSnapshot{}, nil, nil, false,
			errors.Join(err, ErrCorrupt)
	}
	want, err := effect.PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(result, want) {
		return effect.PublicSnapshot{}, nil, nil, false,
			errors.Join(err, ErrCorrupt)
	}
	return snapshot, wire, result, true, nil
}

// PublicSnapshot reads the local snapshot and its exact receipt. Callers
// independently verify the completed SQL promotion effect and note before
// exposing it to anonymous readers.
func (j *NoSQLJournal) PublicSnapshot() (
	effect.PublicSnapshot, bool, error,
) {
	if j == nil || j.db == nil {
		return effect.PublicSnapshot{}, false, ErrCorrupt
	}
	snapshot, _, _, found, err := j.readNoSQLPublicSnapshot()
	if err != nil || !found {
		return effect.PublicSnapshot{}, false, err
	}
	root, err := j.RootAt(snapshot.Proof.Candidate.Size)
	if err != nil || root != snapshot.Proof.Candidate.Root {
		return effect.PublicSnapshot{}, false,
			errors.Join(err, ErrCorrupt)
	}
	return snapshot, true, nil
}

// StorePublicSnapshotFenced persists the exact locally prepared snapshot and
// receipt atomically. A separate completed SQL claim authorizes exposure.
func (j *NoSQLJournal) StorePublicSnapshotFenced(effects effect.Claimer,
	snapshot effect.PublicSnapshot,
) (effect.PublicSnapshot, []byte, error) {
	if j == nil || j.db == nil || !j.fenced ||
		nilNoSQLDependency(effects) ||
		snapshot.Claim.Kind != effect.PublicCAPromotionKind ||
		snapshot.Claim.Generation != effects.Generation() {
		return effect.PublicSnapshot{}, nil, ErrCorrupt
	}
	if err := j.AuthorizePublicCheckpoint(effects,
		snapshot.Proof.Candidate.State); err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	if _, complete, err := effects.Result(snapshot.Claim); err != nil || complete {
		return effect.PublicSnapshot{}, nil,
			errors.Join(err, effect.ErrUnresolved)
	}
	wire, err := snapshot.Marshal()
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	result, err := effect.PublicSnapshotResult(wire)
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	published, err := j.Published()
	if err != nil || published != snapshot.Proof.Candidate.State {
		return effect.PublicSnapshot{}, nil,
			errors.Join(err, ErrConflict)
	}
	prior, priorWire, priorResult, found, err := j.readNoSQLPublicSnapshot()
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	if found {
		root, rootErr := j.RootAt(prior.Proof.Candidate.Size)
		if rootErr != nil || root != prior.Proof.Candidate.Root {
			return effect.PublicSnapshot{}, nil,
				errors.Join(rootErr, ErrCorrupt)
		}
		if snapshot.Proof.Candidate.Size < prior.Proof.Candidate.Size ||
			snapshot.Proof.Candidate.Size == prior.Proof.Candidate.Size &&
				(snapshot.Proof.Candidate.Root != prior.Proof.Candidate.Root ||
					!bytes.Equal(snapshot.Note, prior.Note)) {
			return effect.PublicSnapshot{}, nil, ErrConflict
		}
		if prior.Claim == snapshot.Claim {
			if !bytes.Equal(priorWire, wire) {
				return effect.PublicSnapshot{}, nil, ErrConflict
			}
			return prior, priorResult, nil
		}
	}
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey,
		encodeNoSQLPublished(published))
	tx.Cmp(noSQLJournalTable, noSQLPublicSnapshotKey, priorWire)
	tx.Cmp(noSQLJournalTable, noSQLPublicReceiptKey, priorResult)
	tx.Set(noSQLJournalTable, noSQLPublicSnapshotKey, wire)
	tx.Set(noSQLJournalTable, noSQLPublicReceiptKey, result)
	if err := j.db.Update(tx); err != nil {
		stored, storedWire, storedResult, exists, readErr :=
			j.readNoSQLPublicSnapshot()
		if readErr == nil && exists &&
			bytes.Equal(storedWire, wire) &&
			bytes.Equal(storedResult, result) {
			return stored, storedResult, nil
		}
		if readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return effect.PublicSnapshot{}, nil, ErrConflict
		}
		return effect.PublicSnapshot{}, nil,
			errors.Join(ErrUncertain, err, readErr)
	}
	return snapshot, result, nil
}
