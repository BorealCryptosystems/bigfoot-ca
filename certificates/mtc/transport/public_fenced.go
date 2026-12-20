// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// verifyPublicNote checks the two signatures before comparing their exact
// digests with the checkpoint confirmed by SQL. Note bytes also enter the
// one-shot claim, preventing an equivalent but different note from replaying.
func verifyPublicNote(proof effect.PublicCheckpointProof, note []byte,
	origin, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey,
) error {
	if !proof.Valid() || proof.Candidate.Origin != origin ||
		len(note) == 0 || len(note) > effect.MaxPublicNoteBytes ||
		caPublic == nil || mirrorPublic == nil {
		return effect.ErrInvalid
	}
	caState, caSignature, err := cosign.ParseCheckpointNote(note,
		origin, caName, caPublic)
	if err != nil || caState != proof.Candidate.State ||
		cosign.Verify(caPublic, caSignature, origin, 0,
			caState.Size, caState.Root) != nil {
		return ErrRemote
	}
	mirrorState, mirrorSignature, err := cosign.ParseCheckpointNote(note,
		origin, mirrorName, mirrorPublic)
	if err != nil || mirrorState != caState ||
		cosign.Verify(mirrorPublic, mirrorSignature, origin, 0,
			mirrorState.Size, mirrorState.Root) != nil {
		return ErrRemote
	}
	caDigest, err := cosign.SignatureDigest(caSignature)
	if err != nil || caDigest != proof.CASignatureDigest {
		return ErrRemote
	}
	mirrorDigest, err := cosign.SignatureDigest(mirrorSignature)
	if err != nil || mirrorDigest != proof.MirrorSignatureDigest {
		return ErrRemote
	}
	return nil
}

func publicSnapshotFresh(snapshot effect.PublicSnapshot,
	maxAge time.Duration,
) bool {
	now := time.Now()
	return maxAge > 0 && !now.Before(snapshot.PromotedAt) &&
		now.Sub(snapshot.PromotedAt) <= maxAge
}

func verifyPublicJournalCandidate(public *PublicDistribution,
	proof effect.PublicCheckpointProof,
) error {
	candidate := proof.Candidate
	if candidate.Validate() != nil || candidate.Size == 0 {
		return effect.ErrInvalid
	}
	start, end, err := public.Source.Journal.PublicationInterval(candidate.Size - 1)
	if err != nil || start != candidate.PreviousSize || end != candidate.Size {
		return errors.New("public MTC candidate is not a published interval")
	}
	root, err := public.Source.Journal.RootAt(candidate.Size)
	if err != nil || root != candidate.Root {
		return errors.New("public MTC candidate root differs from journal")
	}
	previousRoot, err := public.Source.Journal.RootAt(candidate.PreviousSize)
	if err != nil || previousRoot != candidate.PreviousRoot {
		return errors.New("public MTC predecessor differs from journal")
	}
	return nil
}

func verifyPublicJournalEntries(ctx context.Context,
	public *PublicDistribution, start, size uint64,
) error {
	for index := start; index < size; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := public.Source.Journal.Entry(index)
		if err != nil || len(entry) == 0 {
			return errors.New("public MTC journal prefix is unavailable")
		}
	}
	return nil
}

func verifyPublicMirrorEntries(ctx context.Context,
	public *PublicMirrorDistribution, start, size uint64,
) error {
	for index := start; index < size; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !public.Replica.HasEntry(index) {
			return errors.New("public MTC mirror prefix is unavailable")
		}
	}
	return nil
}

func (public *PublicDistribution) signedCheckpointFenced(ctx context.Context) (
	checkpoint.State, []byte, error,
) {
	config := public.Source
	published, err := config.Journal.Published()
	if err != nil || published.Size == 0 {
		return checkpoint.State{}, nil, ErrRemote
	}
	root, err := config.Journal.RootAt(published.Size)
	if err != nil || root != published.Root {
		return checkpoint.State{}, nil, ErrRemote
	}
	caState, caSignature, caFound, err := config.View.LatestSignature()
	if err != nil || !caFound || caState != published {
		return checkpoint.State{}, nil, ErrRemote
	}
	remoteState, mirrorSignature, mirrorFound, err :=
		config.Mirror.LatestSignatureFenced(ctx)
	if err != nil || !mirrorFound || remoteState != published {
		return checkpoint.State{}, nil, ErrRemote
	}
	caName, err := certificate.Name(config.CAID)
	if err != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	mirrorName, err := certificate.Name(config.MirrorID)
	if err != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	if caSignature.Name != caName || mirrorSignature.Name != mirrorName ||
		cosign.Verify(config.CAPublic, caSignature, published.Origin,
			0, published.Size, published.Root) != nil ||
		cosign.Verify(config.MirrorPublic, mirrorSignature, published.Origin,
			0, published.Size, published.Root) != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	return checkpointNote(published, caSignature, mirrorSignature,
		config.CAPublic, config.MirrorPublic)
}

func checkpointNote(published checkpoint.State, caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) (checkpoint.State, []byte, error) {
	noteText, err := cosign.NoteText(published.Origin,
		published.Size, published.Root)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	caLine, err := cosign.NoteLine(caSignature.Name, caPublic.Bytes(),
		caSignature.Timestamp, caSignature.Bytes)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	mirrorLine, err := cosign.NoteLine(mirrorSignature.Name, mirrorPublic.Bytes(),
		mirrorSignature.Timestamp, mirrorSignature.Bytes)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	note := make([]byte, 0, len(noteText)+1+len(caLine)+len(mirrorLine))
	note = append(note, noteText...)
	note = append(note, '\n')
	note = append(note, caLine...)
	note = append(note, mirrorLine...)
	return published, note, nil
}

// VerifyCurrentFenced is a read-only precondition for completing mirror
// publication when the CA snapshot belongs to an earlier SQL generation.
// The exact note must still be the signed, currently published checkpoint.
func (public *PublicDistribution) VerifyCurrentFenced(ctx context.Context,
	proof effect.PublicCheckpointProof, note []byte,
) error {
	if public == nil || ctx == nil || ctx.Err() != nil || !proof.Valid() {
		return effect.ErrInvalid
	}
	state, currentNote, err := public.signedCheckpointFenced(ctx)
	if err != nil || state != proof.Candidate.State ||
		!bytes.Equal(note, currentNote) {
		return ErrRemote
	}
	return verifyPublicJournalCandidate(public, proof)
}

// PromoteFenced requires an exact SQL-confirmed checkpoint supplied by the
// CA service. The pinned SQL claim must commit before the local publication.
// A failed or uncertain claim never reaches the local snapshot store.
func (public *PublicDistribution) PromoteFenced(ctx context.Context,
	effects effect.Claimer, proof effect.PublicCheckpointProof,
) error {
	if public == nil || ctx == nil || ctx.Err() != nil ||
		public.Source.Journal == nil || public.Source.View == nil ||
		public.Source.Mirror.RPC == nil || effects == nil ||
		effects.Generation() == 0 || !proof.Valid() {
		return effect.ErrInvalid
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	if !public.Source.Journal.FencedCheckpointsReady() ||
		public.Source.Journal.AuthorizePublicCheckpoint(effects,
			proof.Candidate.State) != nil {
		return effect.ErrConflict
	}
	state, note, err := public.signedCheckpointFenced(ctx)
	if err != nil || state != proof.Candidate.State {
		return ErrRemote
	}
	if err := verifyPublicJournalCandidate(public, proof); err != nil {
		return err
	}
	prior, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil {
		return err
	}
	start := uint64(0)
	if found {
		start = prior.Proof.Candidate.Size
		if start > state.Size {
			return effect.ErrConflict
		}
	}
	if err := verifyPublicJournalEntries(ctx, public, start, state.Size); err != nil {
		return err
	}
	caName, err := certificate.Name(public.Source.CAID)
	if err != nil {
		return effect.ErrInvalid
	}
	mirrorName, err := certificate.Name(public.Source.MirrorID)
	if err != nil {
		return effect.ErrInvalid
	}
	if err := verifyPublicNote(proof, note, state.Origin,
		caName, mirrorName, public.Source.CAPublic,
		public.Source.MirrorPublic); err != nil {
		return err
	}
	previous := public.snapshot.Load()
	if previous != nil && (state.Size < previous.state.Size ||
		state.Size == previous.state.Size && state.Root != previous.state.Root) {
		return effect.ErrConflict
	}
	if previous != nil && state.Size == previous.state.Size &&
		!bytes.Equal(note, previous.note) {
		return effect.ErrConflict
	}
	claim, err := effect.PublicPromotionClaim(effects.Generation(),
		effect.PublicCAPromotionKind, proof, note)
	if err != nil {
		return err
	}
	if found && prior.Claim == claim {
		wire, err := prior.Marshal()
		if err != nil {
			return err
		}
		expected, err := effect.PublicSnapshotResult(wire)
		if err != nil {
			return err
		}
		result, complete, err := effects.Result(claim)
		if err != nil || !complete || !bytes.Equal(result, expected) {
			return effect.ErrUnresolved
		}
		if !publicSnapshotFresh(prior, public.MaxCheckpointAge) {
			return effect.ErrConflict
		}
		public.snapshot.Store(&publicSnapshot{
			state:      prior.Proof.Candidate.State,
			note:       bytes.Clone(prior.Note),
			promotedAt: prior.PromotedAt,
		})
		return nil
	}
	if found && prior.Proof.Candidate.Size == proof.Candidate.Size {
		return effect.ErrConflict
	}
	if err := effects.Claim(claim); err != nil {
		return err
	}
	stored, result, err := public.Source.Journal.StorePublicSnapshotFenced(effects,
		effect.PublicSnapshot{
			Version:    2,
			Claim:      claim,
			Proof:      proof,
			Note:       bytes.Clone(note),
			PromotedAt: time.Now().UTC(),
		})
	if err != nil {
		return err
	}
	if err := effects.Complete(claim, result); err != nil {
		return err
	}
	public.snapshot.Store(&publicSnapshot{
		state:      stored.Proof.Candidate.State,
		note:       bytes.Clone(stored.Note),
		promotedAt: stored.PromotedAt,
	})
	return nil
}

// RestoreFenced exposes only a local snapshot whose receipt matches the exact
// SQL result and checkpoint supplied after a bounded read by the CA service.
func (public *PublicDistribution) RestoreFenced(ctx context.Context,
	proof effect.PublicCheckpointProof, sqlResult []byte,
) error {
	if public == nil || public.Source.Journal == nil || ctx == nil ||
		ctx.Err() != nil || !proof.Valid() ||
		len(sqlResult) == 0 || len(sqlResult) > 16<<10 {
		return effect.ErrInvalid
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	stored, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil || !found || stored.Proof != proof ||
		stored.Claim.Kind != effect.PublicCAPromotionKind {
		return effect.ErrConflict
	}
	wire, err := stored.Marshal()
	if err != nil {
		return err
	}
	expected, err := effect.PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(sqlResult, expected) {
		return effect.ErrConflict
	}
	if err := verifyPublicJournalCandidate(public, proof); err != nil {
		return err
	}
	if err := verifyPublicJournalEntries(ctx, public,
		0, proof.Candidate.Size); err != nil {
		return err
	}
	caName, err := certificate.Name(public.Source.CAID)
	if err != nil {
		return effect.ErrInvalid
	}
	mirrorName, err := certificate.Name(public.Source.MirrorID)
	if err != nil {
		return effect.ErrInvalid
	}
	if err := verifyPublicNote(proof, stored.Note,
		proof.Candidate.Origin, caName, mirrorName,
		public.Source.CAPublic, public.Source.MirrorPublic); err != nil {
		return err
	}
	return restoreBase(&public.snapshot, stored, public.MaxCheckpointAge)
}

// PromoteFenced applies an already committed CA claim received through the
// authenticated private v2 RPC. It verifies the independent replica and exact
// SQL-confirmed proof before the local effect and snapshot commit.
func (public *PublicMirrorDistribution) PromoteFenced(ctx context.Context,
	claim effect.Claim, proof effect.PublicCheckpointProof, note []byte,
) (effect.PublicSnapshot, []byte, error) {
	if public == nil || public.Replica == nil || ctx == nil ||
		ctx.Err() != nil || !proof.Valid() {
		return effect.PublicSnapshot{}, nil, effect.ErrInvalid
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	fenced, err := public.Replica.FencedProtocol()
	if err != nil || !fenced {
		return effect.PublicSnapshot{}, nil, effect.ErrConflict
	}
	current, err := public.Replica.State()
	if err != nil || current != proof.Candidate.State {
		return effect.PublicSnapshot{}, nil, ErrRemote
	}
	localNote, err := public.Replica.CheckpointNote()
	if err != nil || !bytes.Equal(note, localNote) {
		return effect.PublicSnapshot{}, nil, ErrRemote
	}
	origin, caName, caPublic := public.Replica.Identity()
	mirrorName, mirrorPublic := public.Replica.MirrorIdentity()
	if err := verifyPublicNote(proof, note, origin, caName,
		mirrorName, caPublic, mirrorPublic); err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	if err := public.Replica.VerifyPublicCandidate(proof.Candidate); err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	prior, found, err := public.Replica.PublicSnapshot()
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	start := uint64(0)
	if found {
		start = prior.Proof.Candidate.Size
		if start > proof.Candidate.Size ||
			start == proof.Candidate.Size && prior.Claim != claim {
			return effect.PublicSnapshot{}, nil, effect.ErrConflict
		}
	}
	if err := verifyPublicMirrorEntries(ctx, public,
		start, proof.Candidate.Size); err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	expected, err := effect.PublicPromotionClaim(claim.Generation,
		effect.PublicMirrorPromotionKind, proof, note)
	if err != nil || expected != claim {
		return effect.PublicSnapshot{}, nil, effect.ErrInvalid
	}
	previous := public.snapshot.Load()
	if previous != nil && (current.Size < previous.state.Size ||
		current.Size == previous.state.Size && current.Root != previous.state.Root) {
		return effect.PublicSnapshot{}, nil, effect.ErrConflict
	}
	if previous != nil && current.Size == previous.state.Size &&
		!bytes.Equal(note, previous.note) {
		return effect.PublicSnapshot{}, nil, effect.ErrConflict
	}
	stored, result, err := public.Replica.StorePublicSnapshotFenced(
		effect.PublicSnapshot{
			Version:    2,
			Claim:      claim,
			Proof:      proof,
			Note:       bytes.Clone(note),
			PromotedAt: time.Now().UTC(),
		})
	if err != nil {
		return effect.PublicSnapshot{}, nil, err
	}
	// The authenticated restore following SQL completion activates the snapshot.
	return stored, result, nil
}

// RestoreFenced keeps the mirror unavailable until the CA has read the exact
// completed result and checkpoint from SQL and sent them over private mTLS.
func (public *PublicMirrorDistribution) RestoreFenced(ctx context.Context,
	proof effect.PublicCheckpointProof, sqlResult []byte,
) error {
	return public.restoreFenced(ctx, proof, sqlResult, nil)
}

func (public *PublicMirrorDistribution) restoreFenced(ctx context.Context,
	proof effect.PublicCheckpointProof, sqlResult []byte, refresh *confirmedRefresh,
) error {
	if public == nil || public.Replica == nil || ctx == nil ||
		ctx.Err() != nil || !proof.Valid() ||
		len(sqlResult) == 0 || len(sqlResult) > 16<<10 {
		return effect.ErrInvalid
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	stored, found, err := public.Replica.PublicSnapshot()
	if err != nil || !found || stored.Proof != proof ||
		stored.Claim.Kind != effect.PublicMirrorPromotionKind {
		return effect.ErrConflict
	}
	wire, err := stored.Marshal()
	if err != nil {
		return err
	}
	expected, err := effect.PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(sqlResult, expected) {
		return effect.ErrConflict
	}
	origin, caName, caPublic := public.Replica.Identity()
	mirrorName, mirrorPublic := public.Replica.MirrorIdentity()
	if err := verifyPublicNote(proof, stored.Note,
		origin, caName, mirrorName, caPublic, mirrorPublic); err != nil {
		return err
	}
	if err := public.Replica.VerifyPublicCandidate(proof.Candidate); err != nil {
		return err
	}
	if err := verifyPublicMirrorEntries(ctx, public,
		0, proof.Candidate.Size); err != nil {
		return err
	}
	if refresh != nil {
		return public.installRefresh(proof, *refresh)
	}
	return restoreBase(&public.snapshot, stored, public.MaxCheckpointAge)
}
