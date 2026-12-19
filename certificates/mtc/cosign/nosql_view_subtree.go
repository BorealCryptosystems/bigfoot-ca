// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// SignSubtree signs only a subtree proven under the current checkpoint and
// confirmed by the independent guard service.
func (v *NoSQLView) SignSubtree(ctx context.Context, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) (Signature, error) {
	if v == nil || v.db == nil || v.signer == nil || v.fenced ||
		v.localGuard == nil || ctx == nil || ctx.Err() != nil ||
		!merkle.ValidSubtree(start, end) || start == end ||
		len(proof) > 63 {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	state, id, err := v.subtreeReference()
	if err != nil || end > state.Size ||
		!merkle.VerifyConsistency(state.Size, start, end,
			proof, hash, state.Root) {
		return Signature{}, errors.Join(err, ErrView)
	}
	reservation, found, err := v.localGuard.Lookup(ctx, id)
	if err != nil || !found || !reservation.Confirmed ||
		reservation.ID != id || reservation.Candidate.State != state {
		return Signature{}, errors.Join(err, ErrView)
	}
	return v.signer.Sign(v.origin, 0, start, end, hash)
}

func (v *NoSQLView) subtreeReference() (
	checkpoint.State, [32]byte, error,
) {
	state, pending, err := v.State()
	if err != nil || pending || state.Size == 0 {
		return checkpoint.State{}, [32]byte{},
			errors.Join(err, ErrView)
	}
	id, found, err := v.read(viewLatestID, 32)
	if err != nil || !found || len(id) != 32 {
		return checkpoint.State{}, [32]byte{},
			errors.Join(err, ErrView)
	}
	check, checkPending, err := v.State()
	if err != nil || check != state || checkPending {
		return checkpoint.State{}, [32]byte{},
			errors.Join(err, ErrView)
	}
	var candidateID [32]byte
	copy(candidateID[:], id)
	return state, candidateID, nil
}

// SignSubtreeFenced uses a durable authority claim and an independent local
// one-shot intent. An uncertain signer result never triggers a second call.
func (v *NoSQLView) SignSubtreeFenced(ctx context.Context,
	effects effect.Claimer, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) (Signature, effect.Claim, error) {
	if v == nil || v.db == nil || v.signer == nil || v.guard == nil ||
		!v.fenced ||
		nilNoSQLViewStore(effects) || ctx == nil || ctx.Err() != nil {
		return Signature{}, effect.Claim{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	reference, referenceID, err := v.subtreeReference()
	if err != nil || end > reference.Size ||
		!merkle.VerifyConsistency(reference.Size, start, end,
			proof, hash, reference.Root) {
		return Signature{}, effect.Claim{},
			errors.Join(err, ErrView)
	}
	reservation, found, err := v.guard.LookupFenced(ctx, referenceID)
	if err != nil || !found || !reservation.Confirmed ||
		reservation.ID != referenceID ||
		reservation.Candidate.State != reference {
		return Signature{}, effect.Claim{},
			errors.Join(err, ErrView)
	}
	claim, err := subtreeSignClaim(effects.Generation(), v.origin,
		start, end, hash, v.signer)
	if err != nil {
		return Signature{}, effect.Claim{}, err
	}
	reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	})
	if !ok {
		return Signature{}, claim, effect.ErrInvalid
	}
	historical, historicalWire, historicalErr := reader.CompletedEffect(claim.ID)
	stored, complete, resultErr := effects.Result(claim)
	local, _, localFound, localErr := v.readLocalEffectID(claim.ID)
	if localErr != nil {
		return Signature{}, claim, localErr
	}
	if historicalErr == nil {
		if historical.ID != claim.ID || historical.Kind != claim.Kind ||
			historical.Digest != claim.Digest || !localFound ||
			local.Claim != historical ||
			local.Phase != "complete" ||
			!bytes.Equal(local.Result, historicalWire) {
			return Signature{}, claim, effect.ErrConflict
		}
		signature, err := exactSubtreeSignature(historicalWire,
			v.signer, v.origin, start, end, hash)
		return signature, historical, err
	}
	if complete {
		if resultErr != nil || !localFound ||
			local.Claim != claim ||
			local.Phase != "complete" ||
			!bytes.Equal(local.Result, stored) {
			return Signature{}, claim, ErrView
		}
		signature, err := exactSubtreeSignature(stored,
			v.signer, v.origin, start, end, hash)
		return signature, claim, err
	}
	if resultErr == nil {
		if !localFound || local.Claim != claim ||
			local.Phase != "complete" {
			return Signature{}, claim, effect.ErrUnresolved
		}
		signature, err := exactSubtreeSignature(local.Result,
			v.signer, v.origin, start, end, hash)
		if err != nil {
			return Signature{}, claim, err
		}
		if err := effects.Complete(claim, local.Result); err != nil {
			return Signature{}, claim, err
		}
		return signature, claim, nil
	}
	if localFound {
		return Signature{}, claim, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return Signature{}, claim, errors.Join(resultErr, err)
	}
	if err := v.beginLocalEffect(claim); err != nil {
		return Signature{}, claim, err
	}
	signature, err := v.signer.Sign(v.origin, 0, start, end, hash)
	if err != nil {
		return Signature{}, claim, err
	}
	wire, err := json.Marshal(signature)
	if err != nil {
		return Signature{}, claim, err
	}
	if _, err := exactSubtreeSignature(wire, v.signer,
		v.origin, start, end, hash); err != nil {
		return Signature{}, claim, err
	}
	if err := v.completeLocalEffect(claim, wire); err != nil {
		return Signature{}, claim, err
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Signature{}, claim, err
	}
	return signature, claim, nil
}
