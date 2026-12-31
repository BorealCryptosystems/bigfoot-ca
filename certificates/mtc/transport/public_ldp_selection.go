// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"log"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// ScheduleLDP runs after C2SP publication. A transient conflict leaves
// the previous verified envelope usable. The next owner tick re-reads
// confirmation, publication and generation before another selection.
func (p *PublicDistribution) ScheduleLDP(ctx context.Context, effects effect.Claimer, closed bool) {
	reportLDPFailure(ctx, p.SelectLDP(ctx, effects, closed))
}
func reportLDPFailure(ctx context.Context, err error) {
	if err != nil && ctx != nil && ctx.Err() == nil {
		log.Printf("MTC LDP checkpoint selection unavailable: %v", err)
	}
}

// SelectLDP is called by the promotion supervisor only after CA and mirror
// publication. It reuses the completed pair, never starts a signing effect,
// and never delays a standalone issuer until the next selection.
func (p *PublicDistribution) SelectLDP(ctx context.Context, effects effect.Claimer, closed bool) error {
	if p == nil || ctx == nil {
		return errInput
	}
	if !p.LDPEnabled {
		return nil
	}
	j, openErr := ledger.OpenLDPStore(p.Source.Journal)
	if openErr != nil {
		return openErr
	}
	next := p.snapshot.Load()
	if next == nil {
		if closed {
			return nil
		}
		return errInput
	}
	now := time.Now().UTC()
	prior, token, err := j.PromotionBase(ctx)
	if err != nil {
		return err
	}
	if token != nil && !prior.Retired {
		if prior.SelectedAt.After(now) || prior.State.Size > next.state.Size ||
			prior.State.Size == next.state.Size && prior.State != next.state {
			return ledger.ErrConflict
		}
		times, err := p.Source.localTimes(prior.Note, prior.State, now)
		if err != nil {
			return err
		}
		latest, err := j.LatestLDPBoundary()
		if err != nil {
			return err
		}
		number, _, parseErr := ledger.ParseActiveLandmarks(prior.Landmarks, now, p.Source.Limits.MaxResponseBytes, p.Source.Limits.MaxActiveLandmarks)
		if parseErr == nil && latest == number {
			if prior.State == next.state && bytes.Equal(prior.Note, next.note) {
				return nil
			}
			interval := p.LDPCheckpointInterval
			if interval == 0 {
				interval = p.PromotionInterval
			}
			if prior.State.Size < next.state.Size && !closed && now.Sub(prior.SelectedAt) < interval &&
				times.fresh(now, p.MaxCheckpointAge) && !times.due(now, p.MaxCheckpointAge, p.PromotionInterval) {
				return nil
			}
		}
		if prior.State == next.state && !bytes.Equal(prior.Note, next.note) {
			newer, err := p.Source.localTimes(next.note, next.state, now)
			if err != nil || newer.ca.Before(times.ca) || newer.mirror.Before(times.mirror) ||
				!newer.oldest().After(times.oldest()) {
				return ledger.ErrConflict
			}
		}
	}
	if _, err := ldpCheckpointFromNote(next.note, next.state, p.Source, now, p.MaxCheckpointAge); err != nil {
		// Expired closed envelopes cannot be re-signed; immutable tiles remain available.
		if closed && now.Sub(next.promotedAt) > p.MaxCheckpointAge {
			return nil
		}
		return err
	}
	err = j.SelectLDP(ctx, effects, token, next.state, next.note, now, p.Source.Limits.MaxActiveLandmarks)
	if errors.Is(err, ledger.ErrConflict) {
		// Confirmation or a landmark may have advanced. Do not loop or
		// claim this attempt succeeded on a stale owner.
		_, _, readErr := j.LDPSelection(ctx)
		return errors.Join(err, readErr)
	}
	return err
}

// A current confirmation authorizes an earlier immutable prefix, provided
// that both roots are present in the same journal. No equality with the
// current issuance size is required after conditional publication.
func (p *PublicDistribution) authorizeLDP(j *ledger.LDPStore, s ledger.LDPSelection, now time.Time) ([32]byte, error) {
	var empty [32]byte
	origin, err := certificate.LogOrigin(p.Source.CAID, p.Source.LogNumber)
	if err != nil || s.Retired || s.State.Origin != origin || now.Before(s.SelectedAt) || len(s.Note) > p.Source.Limits.MaxResponseBytes {
		return empty, errInput
	}
	_, items, err := ledger.ParseActiveLandmarks(s.Landmarks, now, p.Source.Limits.MaxResponseBytes, p.Source.Limits.MaxActiveLandmarks)
	if err != nil || len(items) < 2 || items[0].Size > s.State.Size {
		return empty, errInput
	}
	if j.FencedCheckpointsReady() {
		if p.Source.ConfirmedCheckpoint == nil {
			return empty, errInput
		}
		confirmed, found, err := p.Source.ConfirmedCheckpoint()
		if err != nil || !found || confirmed.Origin != origin || confirmed.Size < s.State.Size {
			return empty, errInput
		}
		root, err := j.RootAt(confirmed.Size)
		if err != nil || root != confirmed.Root {
			return empty, errInput
		}
	}
	cp, err := ldpCheckpointFromNote(s.Note, s.State, p.Source, now, p.MaxCheckpointAge)
	if err != nil {
		return empty, err
	}
	id := ldp.SnapshotID(origin, ldp.ResponseV3{Checkpoint: cp, Landmarks: s.Landmarks, Window: s.Recent})
	if id == empty {
		return empty, errInput
	}
	return id, nil
}
