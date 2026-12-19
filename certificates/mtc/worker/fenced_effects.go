// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// ClaimedCheckpointEffects handles only the three private Guard/Mirror RPC
// effects. It is deliberately separate from Worker.Step: SQL mode cannot use
// Step until journal prepare/publish, CA signing and checkpoint confirmation
// have their own durable one-shot claims.
type ClaimedCheckpointEffects struct {
	guard           transport.GuardClient
	mirror          transport.MirrorClient
	effects         effect.Claimer
	caPublic        *mldsa.PublicKey
	caName          string
	mirrorName      string
	maxBatch        int
	maxPayloadBytes int
}

func NewClaimedCheckpointEffects(guardClient transport.GuardClient,
	mirrorClient transport.MirrorClient, effects effect.Claimer,
	caPublic *mldsa.PublicKey, caName, mirrorName string,
	maxBatch, maxPayloadBytes int,
) (*ClaimedCheckpointEffects, error) {
	if guardClient.RPC == nil || mirrorClient.RPC == nil ||
		mirrorClient.Origin == "" || mirrorClient.PublicKey == nil ||
		caPublic == nil || caName == "" || mirrorName == "" ||
		caName == mirrorName || effects == nil || effects.Generation() == 0 ||
		bytes.Equal(caPublic.Bytes(), mirrorClient.PublicKey.Bytes()) ||
		maxBatch <= 0 || maxPayloadBytes <= 0 {
		return nil, ErrDivergent
	}
	return &ClaimedCheckpointEffects{
		guard:           guardClient,
		mirror:          mirrorClient,
		effects:         effects,
		caPublic:        caPublic,
		caName:          caName,
		mirrorName:      mirrorName,
		maxBatch:        maxBatch,
		maxPayloadBytes: maxPayloadBytes,
	}, nil
}

// CheckpointEffectClaim derives a stable ID from one exact checkpoint and
// typed payload digest. The digest is computed by the receiving domain's
// ReserveDigest, ConfirmDigest or ApplyDigest function.
func CheckpointEffectClaim(effects effect.Claimer,
	candidate checkpoint.Candidate, kind byte, digest [32]byte,
) (effect.Claim, error) {
	if effects == nil {
		return effect.Claim{}, effect.ErrInvalid
	}
	return CheckpointEffectClaimForGeneration(effects.Generation(),
		candidate, kind, digest)
}

// CheckpointEffectClaimForGeneration reconstructs the original durable
// claim during reconciliation. It grants no right to start a new effect;
// only the SQL claim operation checks current owner generation and lease.
func CheckpointEffectClaimForGeneration(generation uint64,
	candidate checkpoint.Candidate, kind byte, digest [32]byte,
) (effect.Claim, error) {
	if generation == 0 || candidate.Validate() != nil ||
		digest == [32]byte{} {
		return effect.Claim{}, effect.ErrInvalid
	}
	switch kind {
	case guard.ReserveEffectKind, guard.ConfirmEffectKind,
		mirror.ApplyEffectKind:
	default:
		return effect.Claim{}, effect.ErrInvalid
	}
	candidateID, err := candidate.ID()
	if err != nil {
		return effect.Claim{}, err
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("bigfoot-ca/mtc-worker-effect-id/v2\x00"))
	_, _ = hash.Write(candidateID[:])
	_, _ = hash.Write([]byte{kind})
	_, _ = hash.Write(digest[:])
	var id [32]byte
	copy(id[:], hash.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       kind,
	}, nil
}

type guardEffectResponse struct {
	Version     int
	Claim       effect.Claim
	Found       bool
	Reservation guard.Reservation
}

type mirrorEffectResponse struct {
	Version   int
	Claim     effect.Claim
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

func exactGuardResult(result effect.Result,
	claim effect.Claim, preparedID [32]byte,
	candidate checkpoint.Candidate, current guard.Reservation,
	requireConfirmed bool,
) error {
	if !result.Complete || result.Claim != claim {
		return effect.ErrUnresolved
	}
	var receipt guardEffectResponse
	if json.Unmarshal(result.Bytes, &receipt) != nil ||
		receipt.Version != 2 || receipt.Claim != claim || !receipt.Found ||
		receipt.Reservation.ID != preparedID ||
		receipt.Reservation.Candidate != candidate ||
		receipt.Reservation.Confirmed != requireConfirmed ||
		current.ID != preparedID || current.Candidate != candidate ||
		receipt.Reservation.Confirmed && !current.Confirmed {
		return ErrDivergent
	}
	expected, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(result.Bytes, expected) {
		return ErrDivergent
	}
	return nil
}

func exactMirrorResult(result effect.Result, claim effect.Claim,
	state checkpoint.State, mirrorName string,
	public *mldsa.PublicKey,
) (cosign.Signature, error) {
	if !result.Complete || result.Claim != claim {
		return cosign.Signature{}, effect.ErrUnresolved
	}
	var receipt mirrorEffectResponse
	if json.Unmarshal(result.Bytes, &receipt) != nil ||
		receipt.Version != 2 || receipt.Claim != claim ||
		!receipt.Found || receipt.State != state ||
		receipt.Signature.Name != mirrorName ||
		cosign.Verify(public, receipt.Signature, state.Origin,
			0, state.Size, state.Root) != nil {
		return cosign.Signature{}, ErrDivergent
	}
	expected, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(result.Bytes, expected) {
		return cosign.Signature{}, ErrDivergent
	}
	return receipt.Signature, nil
}

type fencedEffectLookup func(context.Context, effect.Claim) (
	effect.Result, bool, error,
)

// executeEffect never repeats a mutating RPC after a claim exists. A complete
// receiver result is compared with its independent business state before
// being recorded in SQL; a pending or absent uncertain result remains blocked.
func (f *ClaimedCheckpointEffects) executeEffect(ctx context.Context,
	claim effect.Claim, lookup fencedEffectLookup,
	verify func(effect.Result) error,
	preclaim func() error, invoke func() error,
) error {
	if f == nil || ctx == nil || ctx.Err() != nil ||
		f.effects == nil || claim.Generation != f.effects.Generation() ||
		!claim.Valid() {
		return effect.ErrInvalid
	}
	prior, found, err := lookup(ctx, claim)
	if err != nil {
		return err
	}
	if found {
		if err := verify(prior); err != nil {
			return err
		}
		stored, complete, err := f.effects.Result(claim)
		if err != nil {
			return err
		}
		if complete {
			if !bytes.Equal(stored, prior.Bytes) {
				return ErrDivergent
			}
			return nil
		}
		return f.effects.Complete(claim, prior.Bytes)
	}
	if err := preclaim(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.effects.Claim(claim); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, effect.ErrUnresolved)
	}
	if err := invoke(); err != nil {
		return err
	}
	result, found, err := lookup(ctx, claim)
	if err != nil || !found || !result.Complete {
		return errors.Join(err, effect.ErrUnresolved)
	}
	if err := verify(result); err != nil {
		return err
	}
	return f.effects.Complete(claim, result.Bytes)
}

func (f *ClaimedCheckpointEffects) ReserveGuard(ctx context.Context,
	preparedID [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash,
) (guard.Reservation, effect.Claim, error) {
	if f == nil || ctx == nil || ctx.Err() != nil ||
		len(proof) > 63 || candidate.Origin != f.mirror.Origin {
		return guard.Reservation{}, effect.Claim{}, effect.ErrInvalid
	}
	id, err := candidate.ID()
	if err != nil || preparedID != id {
		return guard.Reservation{}, effect.Claim{}, effect.ErrInvalid
	}
	digest, err := guard.ReserveDigest(preparedID, candidate, proof)
	if err != nil {
		return guard.Reservation{}, effect.Claim{}, err
	}
	claim, err := CheckpointEffectClaim(f.effects, candidate,
		guard.ReserveEffectKind, digest)
	if err != nil {
		return guard.Reservation{}, effect.Claim{}, err
	}
	var verified guard.Reservation
	verify := func(result effect.Result) error {
		reservation, found, err := f.guard.LookupFenced(ctx, preparedID)
		if err != nil {
			return err
		}
		if !found || reservation.ID != preparedID ||
			reservation.Candidate != candidate {
			return ErrDivergent
		}
		if err := exactGuardResult(result, claim, preparedID,
			candidate, reservation, false); err != nil {
			return err
		}
		verified = reservation
		return nil
	}
	preclaim := func() error {
		_, found, err := f.guard.LookupFenced(ctx, preparedID)
		if err != nil {
			return err
		}
		if found {
			return effect.ErrUnresolved
		}
		return nil
	}
	invoke := func() error {
		_, err := f.guard.ReserveFenced(ctx, claim,
			preparedID, candidate, proof)
		return err
	}
	err = f.executeEffect(ctx, claim, f.guard.LookupFencedEffect,
		verify, preclaim, invoke)
	if err != nil {
		return guard.Reservation{}, claim, err
	}
	return verified, claim, nil
}

func (f *ClaimedCheckpointEffects) ConfirmGuard(ctx context.Context,
	preparedID [32]byte, candidate checkpoint.Candidate,
) (guard.Reservation, effect.Claim, error) {
	if f == nil || ctx == nil || ctx.Err() != nil ||
		candidate.Origin != f.mirror.Origin {
		return guard.Reservation{}, effect.Claim{}, effect.ErrInvalid
	}
	id, err := candidate.ID()
	if err != nil || preparedID != id {
		return guard.Reservation{}, effect.Claim{}, effect.ErrInvalid
	}
	digest, err := guard.ConfirmDigest(preparedID)
	if err != nil {
		return guard.Reservation{}, effect.Claim{}, err
	}
	claim, err := CheckpointEffectClaim(f.effects, candidate,
		guard.ConfirmEffectKind, digest)
	if err != nil {
		return guard.Reservation{}, effect.Claim{}, err
	}
	var verified guard.Reservation
	verify := func(result effect.Result) error {
		reservation, found, err := f.guard.LookupFenced(ctx, preparedID)
		if err != nil {
			return err
		}
		if !found || !reservation.Confirmed ||
			reservation.ID != preparedID || reservation.Candidate != candidate {
			return ErrDivergent
		}
		if err := exactGuardResult(result, claim, preparedID,
			candidate, reservation, true); err != nil {
			return err
		}
		verified = reservation
		return nil
	}
	preclaim := func() error {
		reservation, found, err := f.guard.LookupFenced(ctx, preparedID)
		if err != nil {
			return err
		}
		if !found || reservation.ID != preparedID ||
			reservation.Candidate != candidate {
			return ErrDivergent
		}
		if reservation.Confirmed {
			return effect.ErrUnresolved
		}
		return nil
	}
	invoke := func() error {
		_, err := f.guard.ConfirmFenced(ctx, claim, preparedID)
		return err
	}
	err = f.executeEffect(ctx, claim, f.guard.LookupFencedEffect,
		verify, preclaim, invoke)
	if err != nil {
		return guard.Reservation{}, claim, err
	}
	return verified, claim, nil
}

func (f *ClaimedCheckpointEffects) ApplyMirror(ctx context.Context,
	candidate checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature,
) (cosign.Signature, effect.Claim, error) {
	if f == nil || ctx == nil || ctx.Err() != nil ||
		candidate.Origin != f.mirror.Origin || candidate.Validate() != nil ||
		len(records) == 0 || len(records) > f.maxBatch ||
		candidate.Size-candidate.PreviousSize != uint64(len(records)) ||
		len(proof) > 63 ||
		caSignature.Name != f.caName ||
		cosign.Verify(f.caPublic, caSignature, candidate.Origin,
			0, candidate.Size, candidate.Root) != nil {
		return cosign.Signature{}, effect.Claim{}, effect.ErrInvalid
	}
	total := 0
	for _, record := range records {
		if len(record.Wire) == 0 ||
			len(record.Wire) > f.maxPayloadBytes-total {
			return cosign.Signature{}, effect.Claim{}, effect.ErrInvalid
		}
		total += len(record.Wire)
	}
	digest, err := mirror.ApplyDigest(candidate, records,
		proof, caSignature)
	if err != nil {
		return cosign.Signature{}, effect.Claim{}, err
	}
	claim, err := CheckpointEffectClaim(f.effects, candidate,
		mirror.ApplyEffectKind, digest)
	if err != nil {
		return cosign.Signature{}, effect.Claim{}, err
	}
	var verified cosign.Signature
	verify := func(result effect.Result) error {
		signature, err := exactMirrorResult(result, claim,
			candidate.State, f.mirrorName, f.mirror.PublicKey)
		if err != nil {
			return err
		}
		if err := f.mirror.VerifyCandidateFenced(ctx, candidate); err != nil {
			return err
		}
		verified = signature
		return nil
	}
	preclaim := func() error {
		state, err := f.mirror.StateFenced(ctx)
		if err != nil {
			return err
		}
		if state == candidate.State {
			return effect.ErrUnresolved
		}
		if state.Origin != candidate.Origin ||
			state.Size != candidate.PreviousSize ||
			state.Root != candidate.PreviousRoot {
			return ErrDivergent
		}
		return nil
	}
	invoke := func() error {
		_, err := f.mirror.ApplyFenced(ctx, claim,
			candidate, records, proof, caSignature)
		return err
	}
	err = f.executeEffect(ctx, claim, f.mirror.LookupFencedEffect,
		verify, preclaim, invoke)
	if err != nil {
		return cosign.Signature{}, claim, err
	}
	return verified, claim, nil
}
