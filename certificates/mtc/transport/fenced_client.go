// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type fencedReservationResponse struct {
	Version     int
	Claim       effect.Claim
	Found       bool
	Reservation guard.Reservation
}

type fencedSignatureResponse struct {
	Version   int
	Claim     effect.Claim
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

func (c GuardClient) LatestFenced(ctx context.Context) (
	guard.Reservation, bool, error,
) {
	var response reservationResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		"/internal/mtc/v2/guard/latest", nil, &response)
	if err != nil {
		return guard.Reservation{}, false, guardStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Found &&
		response.Reservation.ID == [32]byte{} {
		return guard.Reservation{}, false, ErrRemote
	}
	return response.Reservation, response.Found, nil
}

func (c GuardClient) LookupFenced(ctx context.Context, id [32]byte) (
	guard.Reservation, bool, error,
) {
	var response reservationResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/guard/lookup", fencedEffectLookupRequest{
			Version: fencedRPCVersion, ID: id,
		}, &response)
	if err != nil {
		return guard.Reservation{}, false, guardStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Found &&
		response.Reservation.ID != id {
		return guard.Reservation{}, false, ErrRemote
	}
	return response.Reservation, response.Found, nil
}

func (c MirrorClient) StateFenced(ctx context.Context) (checkpoint.State, error) {
	var response stateResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		"/internal/mtc/v2/mirror/state", nil, &response)
	if err != nil {
		return checkpoint.State{}, mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.State.Origin != c.Origin ||
		response.State.Validate() != nil {
		return checkpoint.State{}, ErrRemote
	}
	return response.State, nil
}

func (c MirrorClient) LatestSignatureFenced(ctx context.Context) (
	checkpoint.State, cosign.Signature, bool, error,
) {
	var response signatureResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		"/internal/mtc/v2/mirror/latest", nil, &response)
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, false,
			mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.State.Origin != c.Origin ||
		response.State.Validate() != nil || response.Found &&
		cosign.Verify(c.PublicKey, response.Signature, c.Origin,
			0, response.State.Size, response.State.Root) != nil {
		return checkpoint.State{}, cosign.Signature{}, false, ErrRemote
	}
	return response.State, response.Signature, response.Found, nil
}

// VerifyCandidateFenced checks a historical candidate against the mirror's
// independently durable checkpoint history and Merkle roots.
func (c MirrorClient) VerifyCandidateFenced(ctx context.Context,
	candidate checkpoint.Candidate,
) error {
	if ctx == nil || ctx.Err() != nil || c.RPC == nil ||
		candidate.Origin != c.Origin ||
		candidate.Validate() != nil {
		return checkpoint.ErrInvalid
	}
	var response fencedVerifyCheckpointResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/mirror/verify-checkpoint",
		fencedVerifyCheckpointRequest{
			Version:   fencedRPCVersion,
			Candidate: candidate,
		}, &response)
	if err != nil {
		return mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || !response.Verified {
		return ErrRemote
	}
	return nil
}

// ReserveFenced has no v1 fallback. A SQL caller must create and persist its
// one-shot claim before invoking this method.
func (c GuardClient) ReserveFenced(ctx context.Context, claim effect.Claim,
	id [32]byte, candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	digest, err := guard.ReserveDigest(id, candidate, proof)
	if err != nil || !claim.Valid() || claim.Kind != guard.ReserveEffectKind ||
		claim.Digest != digest {
		return guard.Reservation{}, checkpoint.ErrInvalid
	}
	var response fencedReservationResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/guard/reserve", fencedReserveRequest{
			Version: fencedRPCVersion, Claim: claim, ID: id,
			Candidate: candidate, Proof: proof,
		}, &response)
	if err != nil {
		return guard.Reservation{}, guardStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Claim != claim ||
		!response.Found || response.Reservation.ID != id ||
		response.Reservation.Candidate != candidate {
		return guard.Reservation{}, ErrRemote
	}
	return response.Reservation, nil
}

func (c GuardClient) ConfirmFenced(ctx context.Context, claim effect.Claim,
	id [32]byte,
) (guard.Reservation, error) {
	digest, err := guard.ConfirmDigest(id)
	if err != nil || !claim.Valid() || claim.Kind != guard.ConfirmEffectKind ||
		claim.Digest != digest {
		return guard.Reservation{}, checkpoint.ErrInvalid
	}
	var response fencedReservationResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/guard/confirm", fencedConfirmRequest{
			Version: fencedRPCVersion, Claim: claim, ID: id,
		}, &response)
	if err != nil {
		return guard.Reservation{}, guardStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Claim != claim ||
		!response.Found || response.Reservation.ID != id ||
		!response.Reservation.Confirmed {
		return guard.Reservation{}, ErrRemote
	}
	return response.Reservation, nil
}

func (c GuardClient) LookupFencedEffect(ctx context.Context,
	claim effect.Claim,
) (effect.Result, bool, error) {
	return lookupFencedEffect(ctx, c.RPC,
		"/internal/mtc/v2/guard/effect", claim)
}

func (c MirrorClient) ApplyFenced(ctx context.Context,
	claim effect.Claim, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash,
	caSignature cosign.Signature,
) (cosign.Signature, error) {
	digest, err := mirror.ApplyDigest(candidate, records, proof, caSignature)
	if err != nil || !claim.Valid() || claim.Kind != mirror.ApplyEffectKind ||
		claim.Digest != digest {
		return cosign.Signature{}, checkpoint.ErrInvalid
	}
	var response fencedSignatureResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/mirror/apply", fencedApplyRequest{
			Version: fencedRPCVersion, Claim: claim, Candidate: candidate,
			Records: records, Proof: proof, CASignature: caSignature,
		}, &response)
	if err != nil {
		return cosign.Signature{}, mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Claim != claim ||
		!response.Found || response.State != candidate.State ||
		cosign.Verify(c.PublicKey, response.Signature, c.Origin,
			0, candidate.Size, candidate.Root) != nil {
		return cosign.Signature{}, ErrRemote
	}
	return response.Signature, nil
}

func (c MirrorClient) SignSubtreeFenced(ctx context.Context,
	claim effect.Claim, reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) (cosign.Signature, error) {
	digest, err := mirror.SubtreeDigest(reference, referenceSignature,
		start, end, hash, proof)
	if err != nil || !claim.Valid() || claim.Kind != mirror.SubtreeEffectKind ||
		claim.Digest != digest {
		return cosign.Signature{}, checkpoint.ErrInvalid
	}
	var response fencedSignatureResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/mirror/subtree", fencedSubtreeRequest{
			Version: fencedRPCVersion, Claim: claim, Reference: reference,
			ReferenceSignature: referenceSignature, Start: start,
			End: end, Hash: hash, Proof: proof,
		}, &response)
	if err != nil {
		return cosign.Signature{}, mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Claim != claim ||
		!response.Found || response.State != reference ||
		cosign.Verify(c.PublicKey, response.Signature, c.Origin,
			start, end, hash) != nil {
		return cosign.Signature{}, ErrRemote
	}
	return response.Signature, nil
}

func (c MirrorClient) LookupFencedEffect(ctx context.Context,
	claim effect.Claim,
) (effect.Result, bool, error) {
	return lookupFencedEffect(ctx, c.RPC,
		"/internal/mtc/v2/mirror/effect", claim)
}

// PromotePublicFenced reserves the SQL effect before the mirror RPC. A lost
// claim COMMIT or RPC response is not retried here; the active row remains for
// explicit reconciliation against the mirror's durable effect result.
func (c MirrorClient) PromotePublicFenced(ctx context.Context,
	effects effect.Claimer, proof effect.PublicCheckpointProof,
	note []byte, caName, mirrorName string, caPublic *mldsa.PublicKey,
) error {
	if ctx == nil || ctx.Err() != nil || c.RPC == nil ||
		effects == nil || !proof.Valid() ||
		proof.Candidate.Origin != c.Origin {
		return checkpoint.ErrInvalid
	}
	if err := verifyPublicNote(proof, note, c.Origin,
		caName, mirrorName, caPublic, c.PublicKey); err != nil {
		return err
	}
	claim, err := effect.PublicPromotionClaim(effects.Generation(),
		effect.PublicMirrorPromotionKind, proof, note)
	if err != nil {
		return err
	}
	var current fencedPublicCurrentResponse
	status, err := c.RPC.call(ctx, http.MethodGet,
		"/internal/mtc/v2/mirror/public/current", nil, &current)
	if err != nil {
		return mirrorStatus(status, err)
	}
	if current.Version != fencedRPCVersion ||
		current.Found && (!current.Proof.Valid() ||
			current.Claim.Kind != effect.PublicMirrorPromotionKind) {
		return ErrRemote
	}
	if current.Found && (current.Proof.Candidate.Size > proof.Candidate.Size ||
		current.Proof.Candidate.Size == proof.Candidate.Size &&
			(current.Claim != claim || current.Proof != proof ||
				current.NoteDigest != sha256.Sum256(note))) {
		return effect.ErrConflict
	}
	prior, found, err := c.LookupFencedEffect(ctx, claim)
	if err != nil {
		return err
	}
	if found {
		if !prior.Complete {
			return effect.ErrUnresolved
		}
		result, complete, err := effects.Result(claim)
		if err != nil || !complete || !bytes.Equal(result, prior.Bytes) {
			return effect.ErrUnresolved
		}
		return c.RestorePublicFenced(ctx, proof, result)
	}
	if err := effects.Claim(claim); err != nil {
		return err
	}
	var response fencedPublicPromotionResponse
	status, err = c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/mirror/public/promote",
		fencedPublicPromotionRequest{
			Version: fencedRPCVersion,
			Claim:   claim,
			Proof:   proof,
			Note:    note,
		}, &response)
	if err != nil {
		return mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || response.Claim != claim ||
		response.Proof != proof || response.PromotedAt.IsZero() {
		return ErrRemote
	}
	wire, err := (effect.PublicSnapshot{
		Version:    2,
		Claim:      claim,
		Proof:      proof,
		Note:       bytes.Clone(note),
		PromotedAt: response.PromotedAt,
	}).Marshal()
	if err != nil {
		return ErrRemote
	}
	expected, err := effect.PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(response.Result, expected) {
		return ErrRemote
	}
	if err := effects.Complete(claim, response.Result); err != nil {
		return err
	}
	return c.RestorePublicFenced(ctx, proof, response.Result)
}

// RestorePublicFenced is read-only with respect to SQL. The caller supplies
// an exact completed SQL result for the checkpoint already published locally.
func (c MirrorClient) RestorePublicFenced(ctx context.Context,
	proof effect.PublicCheckpointProof, sqlResult []byte,
) error {
	return c.restorePublicFenced(ctx, proof, sqlResult, nil)
}

func (c MirrorClient) restorePublicFenced(ctx context.Context, proof effect.PublicCheckpointProof,
	sqlResult []byte, refresh *confirmedRefresh,
) error {
	if ctx == nil || ctx.Err() != nil || c.RPC == nil ||
		!proof.Valid() || proof.Candidate.Origin != c.Origin ||
		len(sqlResult) == 0 || len(sqlResult) > 16<<10 {
		return checkpoint.ErrInvalid
	}
	var response fencedPublicRestoreResponse
	status, err := c.RPC.call(ctx, http.MethodPost,
		"/internal/mtc/v2/mirror/public/restore",
		fencedPublicRestoreRequest{
			Version: fencedRPCVersion,
			Proof:   proof,
			Result:  sqlResult,
			Refresh: refresh,
		}, &response)
	if err != nil {
		return mirrorStatus(status, err)
	}
	if response.Version != fencedRPCVersion || !response.Restored {
		return ErrRemote
	}
	return nil
}

func lookupFencedEffect(ctx context.Context, client *Client,
	path string, claim effect.Claim,
) (effect.Result, bool, error) {
	if !claim.Valid() {
		return effect.Result{}, false, checkpoint.ErrInvalid
	}
	var response fencedEffectLookupResponse
	_, err := client.call(ctx, http.MethodPost, path,
		fencedEffectLookupRequest{
			Version: fencedRPCVersion, ID: claim.ID,
		}, &response)
	if err != nil {
		return effect.Result{}, false, err
	}
	if response.Version != fencedRPCVersion ||
		response.Found && response.Result.Claim != claim ||
		response.Found && response.Result.Complete && len(response.Result.Bytes) == 0 {
		return effect.Result{}, false, ErrRemote
	}
	return response.Result, response.Found, nil
}
