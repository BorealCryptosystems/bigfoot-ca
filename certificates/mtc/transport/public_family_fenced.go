// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
)

type fencedMirrorPublication interface {
	PromoteFenced(context.Context, effect.Claim, effect.PublicCheckpointProof, []byte) (effect.PublicSnapshot, []byte, error)
	restoreFenced(context.Context, effect.PublicCheckpointProof, []byte, *confirmedRefresh) error
}

// Each request borrows one journal and reuses the single-log receipt checks.
// No cached engine, signer, timer or physical store is allocated for a log.
type familyMirrorPublication struct {
	*PublicMirrorDistribution
	source *mirror.FamilyPublication
}

func (public *PublicMirrorFamilyDistribution) publication(number uint16) (*familyMirrorPublication, error) {
	log, err := public.family.Log(number)
	if err != nil {
		return nil, err
	}
	source, err := log.Publication()
	if err != nil {
		return nil, err
	}
	distribution, err := NewPublicMirrorDistribution(source, public.maxBytes, 1, public.maxAge, "")
	if err != nil {
		return nil, err
	}
	prior, found, err := source.PublicPrefix()
	if err != nil {
		return nil, err
	}
	if found {
		snapshot := &publicSnapshot{state: prior.State, note: prior.Note, promotedAt: prior.PromotedAt}
		if prior.Refreshed {
			snapshot.local = &localTimes{ca: prior.CATime, mirror: prior.MirrorTime}
		}
		distribution.snapshot.Store(snapshot)
	}
	return &familyMirrorPublication{PublicMirrorDistribution: distribution, source: source}, nil
}

func (public *familyMirrorPublication) restoreFenced(ctx context.Context, proof effect.PublicCheckpointProof,
	result []byte, refresh *confirmedRefresh,
) error {
	if err := public.PublicMirrorDistribution.restoreFenced(ctx, proof, result, refresh); err != nil {
		return err
	}
	next := public.snapshot.Load()
	if next == nil || next.state != proof.Candidate.State {
		// A stale but authenticated base remains useful for immutable tiles.
		// The public handler independently refuses stale checkpoint claims.
		base, found, err := public.source.PublicSnapshot()
		if err != nil || !found || base.Proof != proof {
			return effect.ErrConflict
		}
		next = &publicSnapshot{state: base.Proof.Candidate.State, note: base.Note, promotedAt: base.PromotedAt}
	}
	return public.source.CommitPublicPrefix(ctx, proof, result, mirror.PublicPrefix{
		State: next.state, Note: next.note, PromotedAt: next.promotedAt,
		Refreshed: next.refresh != nil || next.local != nil,
	})
}
