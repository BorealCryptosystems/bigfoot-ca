// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// The original publication and its SQL receipt remain immutable. An expired
// receipt can prove the base for a refresh but must never become visible again.
func restoreBase(slot *atomic.Pointer[publicSnapshot], stored effect.PublicSnapshot, maxAge time.Duration) error {
	now := time.Now()
	if now.Before(stored.PromotedAt) || maxAge <= 0 {
		return effect.ErrConflict
	}
	state := stored.Proof.Candidate.State
	if previous := slot.Load(); previous != nil {
		if previous.state.Size > state.Size || previous.state.Size == state.Size && previous.state != state {
			return effect.ErrConflict
		}
		if previous.state == state && (previous.refresh != nil || previous.local != nil) {
			return nil
		}
	}
	if now.Sub(stored.PromotedAt) <= maxAge {
		slot.Store(&publicSnapshot{
			state:      state,
			note:       bytes.Clone(stored.Note),
			promotedAt: stored.PromotedAt,
		})
	}
	return nil
}

type checkpointRefresher interface {
	RefreshPublicCheckpoint(context.Context, effect.RefreshClaimer, effect.PublicRefresh) (cosign.Signature, error)
}

type publicRefreshRequest struct {
	Version int
	Claim   effect.Claim
	Refresh effect.PublicRefresh
	CA      cosign.Signature
}

// The mirror only installs this pair after the CA acknowledges completion of
// both signature claims in SQL over the authenticated publication channel.
type confirmedRefresh struct {
	Claim  effect.Claim
	Period int64
	CA     cosign.Signature
	Mirror cosign.Signature
}

func (r confirmedRefresh) snapshot(proof effect.PublicCheckpointProof, caName, mirrorName string,
	caPublic, mirrorPublic *mldsa.PublicKey, now time.Time, maxAge time.Duration,
) (*publicSnapshot, error) {
	digest, err := cosign.SignatureDigest(r.CA)
	if err != nil {
		return nil, err
	}
	refresh := effect.PublicRefresh{
		Proof:             proof,
		Period:            r.Period,
		CASignatureDigest: digest,
	}
	expected, err := refresh.Claim(r.Claim.Generation, effect.PublicMirrorRefreshKind)
	state := proof.Candidate.State
	if err != nil || expected != r.Claim || r.CA.Name != caName || r.Mirror.Name != mirrorName ||
		r.CA.Timestamp < uint64(r.Period) || r.Mirror.Timestamp == 0 ||
		now.Unix() <= 0 || maxAge <= 0 ||
		max(r.CA.Timestamp, r.Mirror.Timestamp) > uint64(now.Unix()) ||
		cosign.Verify(caPublic, r.CA, state.Origin, 0, state.Size, state.Root) != nil ||
		cosign.Verify(mirrorPublic, r.Mirror, state.Origin, 0, state.Size, state.Root) != nil {
		return nil, effect.ErrConflict
	}
	oldest := time.Unix(int64(min(r.CA.Timestamp, r.Mirror.Timestamp)), 0)
	if now.Sub(oldest) > maxAge {
		return nil, effect.ErrConflict
	}
	_, note, err := checkpointNote(state, r.CA, r.Mirror, caPublic, mirrorPublic)
	if err != nil {
		return nil, err
	}
	return &publicSnapshot{
		state:      state,
		note:       note,
		promotedAt: oldest,
		refresh:    &r,
	}, nil
}

func (c MirrorClient) refreshSignature(ctx context.Context, effects effect.RefreshClaimer,
	refresh effect.PublicRefresh, ca cosign.Signature,
) (confirmedRefresh, error) {
	digest, err := cosign.SignatureDigest(ca)
	if err != nil {
		return confirmedRefresh{}, err
	}
	refresh.CASignatureDigest = digest
	claim, err := refresh.Claim(effects.Generation(), effect.PublicMirrorRefreshKind)
	if err != nil {
		return confirmedRefresh{}, err
	}
	prior, found, err := c.LookupFencedEffect(ctx, claim)
	if err != nil {
		return confirmedRefresh{}, err
	}
	var sig cosign.Signature
	if found {
		wire, complete, err := effects.Result(claim)
		if err != nil || !complete || !prior.Complete || !bytes.Equal(prior.Bytes, wire) ||
			json.Unmarshal(wire, &sig) != nil {
			return confirmedRefresh{}, effect.ErrUnresolved
		}
	} else {
		if err := effects.ClaimRefresh(refresh, claim); err != nil {
			return confirmedRefresh{}, err
		}
		status, err := c.RPC.call(ctx, http.MethodPost, c.fencedPath("public/refresh"),
			publicRefreshRequest{
				Version: fencedRPCVersion,
				Claim:   claim,
				Refresh: refresh,
				CA:      ca,
			}, &sig)
		if err != nil {
			return confirmedRefresh{}, mirrorStatus(status, err)
		}
		state := refresh.Proof.Candidate.State
		if sig.Timestamp == 0 || cosign.Verify(c.PublicKey, sig, state.Origin, 0, state.Size, state.Root) != nil {
			return confirmedRefresh{}, ErrRemote
		}
		wire, err := json.Marshal(sig)
		if err != nil {
			return confirmedRefresh{}, err
		}
		if err := effects.Complete(claim, wire); err != nil {
			return confirmedRefresh{}, err
		}
	}
	return confirmedRefresh{
		Claim:  claim,
		Period: refresh.Period,
		CA:     ca,
		Mirror: sig,
	}, nil
}

// RefreshFenced is called only by the SQL owner's promotion loop after the
// original CA and mirror receipts have been checked. A refresh is independent
// of issuance. GET handlers can only observe the resulting verified snapshot.
func (public *PublicDistribution) RefreshFenced(ctx context.Context, claimer effect.Claimer,
	base effect.PublicSnapshot, mirrorReceipt []byte,
) error {
	effects, ok := claimer.(effect.RefreshClaimer)
	if !ok || public == nil || ctx == nil || ctx.Err() != nil ||
		!base.Proof.Valid() || base.Claim.Kind != effect.PublicCAPromotionKind ||
		len(mirrorReceipt) == 0 || len(mirrorReceipt) > 16<<10 {
		return effect.ErrInvalid
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	source := public.Source
	state := base.Proof.Candidate.State
	view, ok := source.View.(checkpointRefresher)
	if !ok || source.Journal.AuthorizePublicCheckpoint(effects, state) != nil ||
		public.VerifyCurrentFenced(ctx, base.Proof, base.Note) != nil {
		return effect.ErrConflict
	}
	caName, err := certificate.Name(source.CAID)
	if err != nil {
		return err
	}
	mirrorName, err := certificate.Name(source.MirrorID)
	if err != nil {
		return err
	}
	_, ca, err := cosign.ParseCheckpointNote(base.Note, state.Origin, caName, source.CAPublic)
	if err != nil {
		return err
	}
	_, mirror, err := cosign.ParseCheckpointNote(base.Note, state.Origin, mirrorName, source.MirrorPublic)
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Unix() <= 0 || min(ca.Timestamp, mirror.Timestamp) == 0 ||
		max(ca.Timestamp, mirror.Timestamp) > uint64(now.Unix()) {
		return effect.ErrConflict
	}
	oldest := time.Unix(int64(min(ca.Timestamp, mirror.Timestamp)), 0)
	if now.Sub(oldest) < public.MaxCheckpointAge/2 {
		return nil
	}
	// A fixed window bounds signing per owner even if several promotion ticks
	// observe the same state. A window never clears a claim.
	window := max(int64(1), int64(public.MaxCheckpointAge/time.Second)/2)
	refresh := effect.PublicRefresh{
		Proof:  base.Proof,
		Period: now.Unix() / window * window,
	}
	caSignature, err := view.RefreshPublicCheckpoint(ctx, effects, refresh)
	if err != nil {
		return err
	}
	pair, err := source.Mirror.refreshSignature(ctx, effects, refresh, caSignature)
	if err != nil {
		return err
	}
	snapshot, err := pair.snapshot(base.Proof, caName, mirrorName, source.CAPublic,
		source.MirrorPublic, time.Now(), public.MaxCheckpointAge)
	if err != nil {
		return err
	}
	if err := validateRefreshProgress(public.snapshot.Load(), snapshot); err != nil {
		return err
	}
	if err := source.Journal.AuthorizePublicCheckpoint(effects, state); err != nil {
		return err
	}
	if err := source.Mirror.restorePublicFenced(ctx, base.Proof, mirrorReceipt, &pair); err != nil {
		return err
	}
	if err := source.Journal.AuthorizePublicCheckpoint(effects, state); err != nil {
		return err
	}
	public.snapshot.Store(snapshot)
	return nil
}

func validateRefreshProgress(previous, next *publicSnapshot) error {
	if previous == nil {
		return nil
	}
	if previous.state.Size > next.state.Size ||
		previous.state.Size == next.state.Size && previous.state != next.state {
		return effect.ErrConflict
	}
	if previous.state == next.state && previous.local != nil && next.refresh != nil &&
		(next.refresh.CA.Timestamp < uint64(previous.local.ca.Unix()) ||
			next.refresh.Mirror.Timestamp < uint64(previous.local.mirror.Unix())) {
		return effect.ErrConflict
	}
	if previous.state == next.state && previous.refresh != nil {
		old, current := previous.refresh, next.refresh
		if old.CA.Timestamp > current.CA.Timestamp || old.Mirror.Timestamp > current.Mirror.Timestamp ||
			old.Claim == current.Claim && !bytes.Equal(previous.note, next.note) {
			return effect.ErrConflict
		}
	}
	return nil
}

// installRefresh runs under promoteMu after authenticating the original
// publication and comparing its exact SQL receipt to the mirror's receipt.
func (public *PublicMirrorDistribution) installRefresh(proof effect.PublicCheckpointProof, pair confirmedRefresh) error {
	current, err := public.Replica.State()
	if err != nil || current != proof.Candidate.State {
		return effect.ErrConflict
	}
	result, found, err := public.Replica.LookupEffect(pair.Claim.ID)
	if err != nil || !found || result.Claim != pair.Claim || !result.Complete {
		return effect.ErrUnresolved
	}
	wire, err := json.Marshal(pair.Mirror)
	if err != nil || !bytes.Equal(result.Bytes, wire) {
		return effect.ErrConflict
	}
	_, caName, caPublic := public.Replica.Identity()
	mirrorName, mirrorPublic := public.Replica.MirrorIdentity()
	next, err := pair.snapshot(proof, caName, mirrorName, caPublic, mirrorPublic, time.Now(), public.MaxCheckpointAge)
	if err != nil {
		return err
	}
	if err := validateRefreshProgress(public.snapshot.Load(), next); err != nil {
		return err
	}
	public.snapshot.Store(next)
	return nil
}
