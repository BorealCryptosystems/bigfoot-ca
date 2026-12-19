// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// PublicSnapshot returns only a completed local publication receipt. The
// caller still verifies the note signatures and the journal prefix before
// making the restored snapshot visible to anonymous readers.
func (j *Journal) PublicSnapshot() (effect.PublicSnapshot, bool, error) {
	if j == nil || j.db == nil {
		return effect.PublicSnapshot{}, false, ErrCorrupt
	}
	var snapshot effect.PublicSnapshot
	var found bool
	err := j.db.View(func(tx *bbolt.Tx) error {
		var readErr error
		snapshot, found, readErr = effect.ReadPublicSnapshot(tx)
		return readErr
	})
	if err != nil || !found {
		return snapshot, found, err
	}
	root, err := j.RootAt(snapshot.Proof.Candidate.Size)
	if err != nil || root != snapshot.Proof.Candidate.Root {
		return effect.PublicSnapshot{}, false, ErrCorrupt
	}
	return snapshot, true, nil
}

// StorePublicSnapshotFenced commits the exact local snapshot only while its
// SQL claim is pending. The caller closes the SQL result before exposure.
func (j *Journal) StorePublicSnapshotFenced(effects effect.Claimer,
	snapshot effect.PublicSnapshot) (
	effect.PublicSnapshot, []byte, error,
) {
	if j == nil || j.db == nil || effects == nil ||
		snapshot.Claim.Kind != effect.PublicCAPromotionKind ||
		snapshot.Claim.Generation != effects.Generation() {
		return effect.PublicSnapshot{}, nil, ErrCorrupt
	}
	if _, complete, err := effects.Result(snapshot.Claim); err != nil || complete {
		return effect.PublicSnapshot{}, nil, effect.ErrUnresolved
	}
	var stored effect.PublicSnapshot
	var result []byte
	err := j.db.Update(func(tx *bbolt.Tx) error {
		if err := requireCheckpointMode(tx, true); err != nil {
			return err
		}
		published, err := decodePublished(tx.Bucket(metaBucket))
		if err != nil || published != snapshot.Proof.Candidate.State {
			return ErrCorrupt
		}
		result, err = effect.WritePublicSnapshot(tx, snapshot)
		if err != nil {
			return err
		}
		stored, _, err = effect.ReadPublicSnapshot(tx)
		return err
	})
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	return stored, result, nil
}
