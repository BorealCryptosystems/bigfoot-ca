// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// CheckpointSignClaim derives the expected effect without accessing the HSM.
func (v *NoSQLView) CheckpointSignClaim(generation uint64,
	id [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash, timestamp uint64,
) (effect.Claim, error) {
	if v == nil || v.signer == nil || !v.fenced {
		return effect.Claim{}, ErrView
	}
	return CheckpointSignClaim(generation, id, candidate,
		proof, timestamp, v.signer)
}

// SignCheckpointFenced never invokes the signer until the one-shot authority
// claim is durable. A pending view intent or uncertain claim bars a second
// signing call; only an exact stored signature can complete reconciliation.
func (v *NoSQLView) SignCheckpointFenced(ctx context.Context,
	effects effect.Claimer, id [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash, timestamp uint64,
) (Signature, effect.Claim, error) {
	if ctx == nil || ctx.Err() != nil || v == nil || v.db == nil ||
		!v.fenced ||
		v.signer == nil || v.guard == nil ||
		nilNoSQLViewStore(effects) || candidate.Origin != v.origin {
		return Signature{}, effect.Claim{}, ErrView
	}
	claim, err := CheckpointSignClaim(effects.Generation(), id,
		candidate, proof, timestamp, v.signer)
	if err != nil {
		return Signature{}, effect.Claim{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	stored, complete, resultErr := effects.Result(claim)
	local, signed, pending, err := v.localCheckpointSignature(id,
		candidate)
	if err != nil {
		return Signature{}, claim, err
	}
	if complete {
		if resultErr != nil {
			return Signature{}, claim, resultErr
		}
		if !signed || !exactCheckpointSignature(stored, local,
			candidate, v.signer, timestamp) {
			return Signature{}, claim, ErrView
		}
		return local, claim, nil
	}
	if resultErr == nil {
		if !signed || local.Timestamp != timestamp {
			return Signature{}, claim, effect.ErrUnresolved
		}
		wire, err := json.Marshal(local)
		if err != nil {
			return Signature{}, claim, err
		}
		if err := effects.Complete(claim, wire); err != nil {
			return Signature{}, claim, err
		}
		return local, claim, nil
	}
	if signed || pending {
		return Signature{}, claim, effect.ErrUnresolved
	}
	reservation, found, err := v.guard.LookupFenced(ctx, id)
	if err != nil || !found || reservation.ID != id ||
		reservation.Candidate != candidate {
		return Signature{}, claim, errors.Join(err, ErrView)
	}
	if err := effects.Claim(claim); err != nil {
		return Signature{}, claim, errors.Join(resultErr, err)
	}
	signature, err := v.signCheckpointClaimed(ctx, id, candidate,
		proof, timestamp)
	if err != nil {
		return Signature{}, claim, err
	}
	wire, err := json.Marshal(signature)
	if err != nil {
		return Signature{}, claim, err
	}
	if !exactCheckpointSignature(wire, signature,
		candidate, v.signer, timestamp) {
		return Signature{}, claim, ErrView
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Signature{}, claim, err
	}
	return signature, claim, nil
}
