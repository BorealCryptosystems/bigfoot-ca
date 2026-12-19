// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"

	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// VerifyPublicCandidate checks both checkpoint roots against the mirror's
// independent log and its checkpoint history. It accepts an older published
// checkpoint for read-only restoration after the mirror has advanced.
func (r *Replica) VerifyPublicCandidate(candidate checkpoint.Candidate) error {
	if r == nil || r.state == nil || r.log == nil ||
		candidate.Origin != r.origin || candidate.Validate() != nil {
		return ErrReplica
	}
	root, err := r.log.RootAt(candidate.Size)
	if err != nil || root != candidate.Root {
		return ErrReplica
	}
	previousRoot, err := r.log.RootAt(candidate.PreviousSize)
	if err != nil || previousRoot != candidate.PreviousRoot {
		return ErrReplica
	}
	return r.state.View(func(tx *bbolt.Tx) error {
		checkpoints := tx.Bucket(checkpointsBucket)
		if checkpoints == nil {
			return ErrReplica
		}
		key := sizeKey(candidate.Size)
		if !bytes.Equal(checkpoints.Get(key[:]), candidate.Root[:]) {
			return ErrReplica
		}
		if candidate.PreviousSize == 0 {
			if candidate.PreviousRoot != merkle.EmptyHash() {
				return ErrReplica
			}
			return nil
		}
		key = sizeKey(candidate.PreviousSize)
		if !bytes.Equal(checkpoints.Get(key[:]), candidate.PreviousRoot[:]) {
			return ErrReplica
		}
		return nil
	})
}

// PublicSnapshot requires a completed local receipt and a matching root in
// the independently persisted mirror log.
func (r *Replica) PublicSnapshot() (effect.PublicSnapshot, bool, error) {
	if r == nil || r.state == nil || r.log == nil {
		return effect.PublicSnapshot{}, false, ErrReplica
	}
	var snapshot effect.PublicSnapshot
	var found bool
	err := r.state.View(func(tx *bbolt.Tx) error {
		var readErr error
		snapshot, found, readErr = effect.ReadPublicSnapshot(tx)
		return readErr
	})
	if err != nil || !found {
		return snapshot, found, err
	}
	root, err := r.log.RootAt(snapshot.Proof.Candidate.Size)
	if err != nil || root != snapshot.Proof.Candidate.Root {
		return effect.PublicSnapshot{}, false, ErrReplica
	}
	return snapshot, true, nil
}

// StorePublicSnapshotFenced never creates an SQL claim. Its authenticated v2
// caller must present the claim already committed on the CA's pinned lease.
func (r *Replica) StorePublicSnapshotFenced(snapshot effect.PublicSnapshot) (
	effect.PublicSnapshot, []byte, error,
) {
	if r == nil || r.state == nil || r.log == nil ||
		snapshot.Claim.Kind != effect.PublicMirrorPromotionKind {
		return effect.PublicSnapshot{}, nil, ErrReplica
	}
	root, err := r.log.RootAt(snapshot.Proof.Candidate.Size)
	if err != nil || root != snapshot.Proof.Candidate.Root {
		return effect.PublicSnapshot{}, nil, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var stored effect.PublicSnapshot
	var result []byte
	err = r.state.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if !mirrorModeAllows(meta, true) {
			return ErrReplica
		}
		current, err := readState(meta, r.origin)
		if err != nil || current != snapshot.Proof.Candidate.State {
			return ErrReplica
		}
		key := sizeKey(snapshot.Proof.Candidate.Size)
		checkpointRoot := tx.Bucket(checkpointsBucket).Get(key[:])
		if !bytes.Equal(checkpointRoot, snapshot.Proof.Candidate.Root[:]) {
			return ErrReplica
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
