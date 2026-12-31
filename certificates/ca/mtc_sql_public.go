// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

var errMTCSQLPublic = errors.New("MTC SQL public checkpoint is unavailable")

// mtcSQLPublicProof converts only a validated SQL checkpoint row into the
// identity checked again against signatures and the immutable journal prefix
// by the public distribution transport.
func mtcSQLPublicProof(record db.MTCSQLConfirmedCheckpoint) (
	effect.PublicCheckpointProof, error,
) {
	proof := effect.PublicCheckpointProof{
		Version:     record.Version,
		CandidateID: record.CandidateID,
		Candidate: checkpoint.Candidate{
			State: checkpoint.State{
				Origin: record.Origin,
				Size:   record.Size,
				Root:   record.Root,
			},
			PreviousSize: record.PreviousSize,
			PreviousRoot: record.PreviousRoot,
		},
		CASignatureDigest:     record.CASignatureDigest,
		MirrorSignatureDigest: record.MirrorSignatureDigest,
		EffectIDs:             record.EffectIDs,
	}
	if !proof.Valid() {
		return effect.PublicCheckpointProof{}, errMTCSQLPublic
	}
	return proof, nil
}

// promoteMTCSQLPublic reserves each public effect through the pinned SQL
// owner before CA or mirror publication. An uncertain claim or result leaves
// the operation unresolved; this function never infers success by readback.
func promoteMTCSQLPublic(ctx context.Context, store *db.DB,
	public *transport.PublicDistribution, owner *worker.Worker,
) error {
	return owner.WithFencedPublication(ctx, func() error {
		return promoteMTCSQLPublicLocked(ctx, store, public)
	})
}

func promoteMTCSQLPublicLocked(ctx context.Context, store *db.DB,
	public *transport.PublicDistribution,
) error {
	return promoteMTCSQLPublicSelected(ctx, store, public, true)
}

func promoteMTCSQLPublicSelected(ctx context.Context, store *db.DB, public *transport.PublicDistribution, refresh bool) error {
	if ctx == nil || ctx.Err() != nil || store == nil || public == nil ||
		public.Source.Journal == nil || public.Source.Mirror.RPC == nil ||
		store.MTCSQLContinuityHealth() != nil {
		return errMTCSQLPublic
	}
	origin, err := certificate.LogOrigin(public.Source.CAID, public.Source.LogNumber)
	if err != nil {
		return err
	}
	record, found, err := store.ReadMTCSQLConfirmedCheckpointForOrigin(authorityRoleTable, origin)
	if err != nil {
		return err
	}
	if !found {
		published, err := public.Source.Journal.Published()
		if err != nil || published.Size != 0 {
			return errMTCSQLPublic
		}
		root, err := public.Source.Journal.RootAt(0)
		if err != nil || published.Root != root {
			return errMTCSQLPublic
		}
		_, hasSnapshot, err := public.Source.Journal.PublicSnapshot()
		if err != nil || hasSnapshot {
			return errMTCSQLPublic
		}
		return nil
	}
	proof, err := mtcSQLPublicProof(record)
	if err != nil {
		return err
	}
	effects, err := store.NewMTCSQLJournalEffectClaimer(authorityRoleTable, origin)
	if err != nil {
		return err
	}
	selectLDP := func() error {
		if err := store.MTCSQLContinuityHealth(); err != nil {
			return err
		}
		public.ScheduleLDP(ctx, effects, !refresh)
		return errors.Join(ctx.Err(), store.MTCSQLContinuityHealth())
	}
	prior, priorFound, err := public.Source.Journal.PublicSnapshot()
	if err != nil {
		return err
	}
	if priorFound && prior.Proof == proof {
		if _, err := restoreMTCSQLPublic(ctx, store, public); err != nil {
			return err
		}
		if err := public.VerifyCurrentFenced(ctx, proof,
			prior.Note); err != nil {
			return err
		}
		prototype, err := effect.PublicPromotionClaim(
			prior.Claim.Generation, effect.PublicMirrorPromotionKind,
			proof, prior.Note)
		if err != nil {
			return err
		}
		status, mirrorFound, err := store.ReadMTCSQLEffectStatus(
			authorityRoleTable, prototype.ID)
		if err != nil {
			return err
		}
		if mirrorFound {
			if !status.Complete {
				return db.ErrMTCSQLEffectUncertain
			}
			expected, err := effect.PublicPromotionClaim(
				status.Claim.Generation,
				effect.PublicMirrorPromotionKind, proof, prior.Note)
			if err != nil || status.Claim != expected {
				return errMTCSQLPublic
			}
			if !refresh {
				return selectLDP()
			}
			if err := public.RefreshFenced(ctx, effects, prior, status.Result); err != nil {
				return err
			}
			return selectLDP()
		}
	} else if err := public.PromoteFenced(ctx, effects, proof); err != nil {
		return err
	}
	// The local snapshot is the exact note and receipt persisted by the CA
	// promotion. The mirror independently verifies it before its own effect.
	snapshot, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil {
		return err
	}
	if !found || snapshot.Proof != proof {
		return errMTCSQLPublic
	}
	if err := public.VerifyCurrentFenced(ctx, proof,
		snapshot.Note); err != nil {
		return err
	}
	caName, err := certificate.Name(public.Source.CAID)
	if err != nil {
		return err
	}
	mirrorName, err := certificate.Name(public.Source.MirrorID)
	if err != nil {
		return err
	}
	if err := store.MTCSQLContinuityHealth(); err != nil {
		return err
	}
	if err := public.Source.Mirror.PromotePublicFenced(ctx, effects,
		proof, snapshot.Note, caName, mirrorName,
		public.Source.CAPublic); err != nil {
		return err
	}
	return selectLDP()
}

// restoreMTCSQLPublic only re-exposes a locally persisted CA snapshot when
// it belongs to the SQL-confirmed journal prefix and its original completed
// claim and exact result remain durable. The transport checks signatures,
// journal entries and original age. This read path does not require the
// current owner generation.
func restoreMTCSQLPublic(ctx context.Context, store *db.DB,
	public *transport.PublicDistribution,
) (bool, error) {
	return restoreMTCSQLPublicSelected(ctx, store, public, true)
}

// mirrorRestore is false on anonymous reads: no RPC or durable mutation occurs.
func restoreMTCSQLPublicSelected(ctx context.Context, store *db.DB, public *transport.PublicDistribution, mirrorRestore bool) (bool, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || public == nil ||
		public.Source.Journal == nil {
		return false, errMTCSQLPublic
	}
	snapshot, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil || !found {
		return false, err
	}
	if snapshot.Claim.Kind != effect.PublicCAPromotionKind ||
		!snapshot.Proof.Valid() {
		return false, errMTCSQLPublic
	}
	origin, err := certificate.LogOrigin(public.Source.CAID, public.Source.LogNumber)
	if err != nil {
		return false, err
	}
	confirmed, confirmedFound, err := store.ReadMTCSQLConfirmedCheckpointForOrigin(authorityRoleTable, origin)
	if err != nil || !confirmedFound ||
		confirmed.Origin != snapshot.Proof.Candidate.Origin ||
		confirmed.Size < snapshot.Proof.Candidate.Size {
		return false, errMTCSQLPublic
	}
	confirmedRoot, err := public.Source.Journal.RootAt(confirmed.Size)
	if err != nil || confirmedRoot != confirmed.Root {
		return false, errMTCSQLPublic
	}
	claim, result, err := store.ReadMTCSQLCompletedEffect(
		authorityRoleTable, snapshot.Claim.ID)
	if err != nil {
		return false, err
	}
	if claim != snapshot.Claim {
		return false, errMTCSQLPublic
	}
	if err := public.RestoreFenced(ctx, snapshot.Proof, result); err != nil {
		return false, err
	}
	if !mirrorRestore {
		return true, nil
	}
	// The mirror has an independent publication receipt. Its effect ID is
	// stable across owner generations, but its original generation must be
	// recovered from SQL and compared before the private restore RPC.
	prototype, err := effect.PublicPromotionClaim(
		snapshot.Claim.Generation, effect.PublicMirrorPromotionKind,
		snapshot.Proof, snapshot.Note)
	if err != nil {
		return true, err
	}
	status, mirrorFound, err := store.ReadMTCSQLEffectStatus(
		authorityRoleTable, prototype.ID)
	if err != nil {
		return true, err
	}
	if !mirrorFound {
		// The CA snapshot was committed before mirror publication began.
		// The owner may reserve that independent effect after recovery.
		return true, nil
	}
	if !status.Complete {
		return true, db.ErrMTCSQLEffectUncertain
	}
	expected, err := effect.PublicPromotionClaim(
		status.Claim.Generation, effect.PublicMirrorPromotionKind,
		snapshot.Proof, snapshot.Note)
	if err != nil || status.Claim != expected {
		return true, errMTCSQLPublic
	}
	if err := public.Source.Mirror.RestorePublicFenced(ctx,
		snapshot.Proof, status.Result); err != nil {
		return true, err
	}
	return true, nil
}
