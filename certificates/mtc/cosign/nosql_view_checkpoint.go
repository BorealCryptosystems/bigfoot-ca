// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func (v *NoSQLView) localCheckpointSignature(id [32]byte,
	candidate checkpoint.Candidate,
) (Signature, bool, bool, error) {
	state, pending, err := v.State()
	if err != nil {
		return Signature{}, false, false, err
	}
	if state == candidate.State {
		if pending {
			return Signature{}, false, false, ErrView
		}
		signature, err := v.FencedSignature(id, candidate)
		return signature, err == nil, false, err
	}
	if state.Size != candidate.PreviousSize ||
		state.Root != candidate.PreviousRoot {
		return Signature{}, false, false, ErrView
	}
	if pending {
		wire, found, err := v.read(viewPending, pendingSize)
		if err != nil || !found || !matchesPending(wire, id, candidate) {
			return Signature{}, false, false,
				errors.Join(err, ErrView)
		}
	}
	return Signature{}, false, pending, nil
}

// SignCheckpoint checks the independent guard reservation and persists the
// local one-shot signing intent before using the signer. A pending intent
// with no exact durable signature requires reconciliation, not another call.
func (v *NoSQLView) SignCheckpoint(ctx context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash, timestamp uint64,
) (Signature, error) {
	if v == nil || v.db == nil || v.signer == nil || v.fenced ||
		v.localGuard == nil || ctx == nil || ctx.Err() != nil ||
		candidate.Origin != v.origin || !validPreparedCandidate(id, candidate) {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	reservation, found, err := v.localGuard.Lookup(ctx, id)
	if err != nil || !found || reservation.ID != id ||
		reservation.Candidate != candidate {
		return Signature{}, errors.Join(err, ErrView)
	}
	prior, signed, pending, err := v.localCheckpointSignature(id,
		candidate)
	if err != nil {
		return Signature{}, err
	}
	if signed {
		return prior, nil
	}
	if pending {
		return Signature{}, effect.ErrUnresolved
	}
	state, currentWire, err := v.current()
	if err != nil || state.Size != candidate.PreviousSize ||
		state.Root != candidate.PreviousRoot {
		return Signature{}, errors.Join(err, ErrView)
	}
	if state.Size == 0 {
		if len(proof) != 0 {
			return Signature{}, ErrView
		}
	} else if !merkle.VerifyConsistency(candidate.Size, 0, state.Size,
		proof, state.Root, candidate.Root) {
		return Signature{}, ErrView
	}
	pendingWire := encodePending(id, candidate)
	prepare := new(database.Tx)
	prepare.Cmp(noSQLViewTable, viewCurrent, currentWire)
	prepare.Cmp(noSQLViewTable, viewPending, nil)
	prepare.Set(noSQLViewTable, viewPending, pendingWire)
	if err := v.db.Update(prepare); err != nil {
		return Signature{}, err
	}
	return v.signAndCommitCheckpoint(id, candidate, currentWire,
		pendingWire, timestamp)
}

// signAndCommitCheckpoint has no authorization logic. Its callers must hold
// v.mu, verify the guard reservation and persist the exact pending intent.
func (v *NoSQLView) signAndCommitCheckpoint(id [32]byte,
	candidate checkpoint.Candidate, currentWire, pendingWire []byte,
	timestamp uint64,
) (Signature, error) {
	signature, err := v.signer.Sign(v.origin, timestamp,
		0, candidate.Size, candidate.Root)
	if err != nil || signature.Name != v.signer.name ||
		signature.Timestamp != timestamp ||
		Verify(v.signer.public, signature, v.origin,
			0, candidate.Size, candidate.Root) != nil ||
		len(signature.Bytes) != 2420 {
		return Signature{}, errors.Join(err, ErrView)
	}
	var signatureWire [8 + 2420]byte
	binary.BigEndian.PutUint64(signatureWire[:8], timestamp)
	copy(signatureWire[8:], signature.Bytes)
	commit := new(database.Tx)
	commit.Cmp(noSQLViewTable, viewCurrent, currentWire)
	commit.Cmp(noSQLViewTable, viewPending, pendingWire)
	commit.Set(noSQLViewTable, viewCurrent, encodeState(candidate.State))
	commit.Set(noSQLViewTable, viewLatestID, id[:])
	commit.Set(noSQLViewTable, viewSignature, signatureWire[:])
	commit.Del(noSQLViewTable, viewPending)
	if err := v.db.Update(commit); err != nil {
		stored, complete, _, readErr :=
			v.localCheckpointSignature(id, candidate)
		if readErr == nil && complete &&
			stored.Timestamp == signature.Timestamp &&
			bytes.Equal(stored.Bytes, signature.Bytes) {
			return stored, nil
		}
		return Signature{}, errors.Join(err, readErr, ErrView)
	}
	return signature, nil
}

// signCheckpointClaimed runs only after the authority's SQL claim succeeded.
// It persists a pending intent before HSM use and never reuses that intent to
// authorize another signing call after an uncertain result.
func (v *NoSQLView) signCheckpointClaimed(ctx context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
	timestamp uint64,
) (Signature, error) {
	state, pending, err := v.State()
	if err != nil || pending || state.Size != candidate.PreviousSize ||
		state.Root != candidate.PreviousRoot {
		return Signature{}, errors.Join(err, ErrView)
	}
	if state.Size == 0 {
		if len(proof) != 0 {
			return Signature{}, ErrView
		}
	} else if !merkle.VerifyConsistency(candidate.Size, 0, state.Size,
		proof, state.Root, candidate.Root) {
		return Signature{}, ErrView
	}
	currentWire := encodeState(state)
	pendingWire := encodePending(id, candidate)
	prepare := new(database.Tx)
	prepare.Cmp(noSQLViewTable, viewCurrent, currentWire)
	prepare.Cmp(noSQLViewTable, viewPending, nil)
	prepare.Set(noSQLViewTable, viewPending, pendingWire)
	if err := v.db.Update(prepare); err != nil {
		return Signature{}, err
	}
	reservation, found, err := v.guard.LookupFenced(ctx, id)
	if err != nil || !found || reservation.ID != id ||
		reservation.Candidate != candidate {
		return Signature{}, errors.Join(err, ErrView)
	}
	return v.signAndCommitCheckpoint(id, candidate, currentWire,
		pendingWire, timestamp)
}
