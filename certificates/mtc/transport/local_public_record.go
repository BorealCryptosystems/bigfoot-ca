// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

type localPublicStore interface {
	LocalPublicRecord(context.Context) (ledger.LocalPublicRecord, []byte, error)
	StoreLocalPublicRecord(context.Context, []byte, ledger.LocalPublicRecord) error
	AdvanceFamilyPublicPromotion(context.Context, uint16) error
}

// restoreLocalPublic authenticates persisted bytes without promoting or
// refreshing them. Signature production times, never restart time, determine
// freshness. Old authenticated immutable prefixes remain usable for tiles.
func (p *PublicDistribution) restoreLocalPublic(ctx context.Context) (ledger.LocalPublicRecord, []byte, error) {
	store, ok := p.Source.Journal.(localPublicStore)
	if !ok || ctx == nil {
		return ledger.LocalPublicRecord{}, nil, errInput
	}
	record, token, err := store.LocalPublicRecord(ctx)
	if err != nil {
		return record, nil, err
	}
	if len(record.Note) == 0 {
		p.snapshot.Store(nil)
		return record, token, nil
	}
	if len(record.Note) > p.Source.Limits.MaxResponseBytes {
		return record, nil, errInput
	}
	origin, err := certificate.LogOrigin(p.Source.CAID, p.Source.LogNumber)
	if err != nil {
		return record, nil, err
	}
	name, err := certificate.Name(p.Source.CAID)
	if err != nil {
		return record, nil, err
	}
	state, _, err := cosign.ParseCheckpointNote(record.Note, origin, name, p.Source.CAPublic)
	if err != nil || state.Size == 0 || state.Size > record.CheckedSize {
		return record, nil, errors.Join(errInput, err)
	}
	root, err := p.Source.Journal.RootAt(state.Size)
	if err != nil || root != state.Root {
		return record, nil, errors.Join(errInput, err)
	}
	times, err := p.Source.localTimes(record.Note, state, time.Now())
	if err != nil {
		return record, nil, err
	}
	p.snapshot.Store(&publicSnapshot{
		state:      state,
		note:       bytes.Clone(record.Note),
		promotedAt: times.oldest(),
		local:      &times,
	})
	return record, token, nil
}

// promoteLocalBounded checks at most maxEntries new entries. Partial progress
// is durable but does not expose a larger prefix. The family supervisor calls
// this for its current log and at most one closed log per pass. Only the current
// log may use the existing same-head refresh RPC; closed notes stay original.
func (p *PublicDistribution) promoteLocalBounded(ctx context.Context, maxEntries int, refresh bool) (bool, error) {
	if p == nil || ctx == nil || maxEntries <= 0 {
		return false, errInput
	}
	p.promoteMu.Lock()
	defer p.promoteMu.Unlock()
	record, token, err := p.restoreLocalPublic(ctx)
	if err != nil {
		return false, err
	}
	published, err := p.Source.Journal.Published()
	if err != nil {
		return false, err
	}
	if published.Size == 0 {
		return false, nil
	}
	state, note, err := p.Source.publishedCheckpoint()
	if err != nil {
		return false, err
	}
	root, err := p.Source.Journal.RootAt(state.Size)
	if err != nil || root != state.Root || record.CheckedSize > state.Size {
		return false, errors.Join(errInput, err)
	}
	previous := p.snapshot.Load()
	if previous != nil && (state.Size < previous.state.Size || state.Size == previous.state.Size && state != previous.state) {
		return false, errInput
	}
	next := record
	next.Note = bytes.Clone(record.Note)
	for scanned := 0; next.CheckedSize < state.Size && scanned < maxEntries; scanned++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		entry, err := p.Source.Journal.Entry(next.CheckedSize)
		if err != nil || len(entry) == 0 {
			return false, errors.Join(errInput, err)
		}
		next.CheckedSize++
	}
	next.CheckedRoot, err = p.Source.Journal.RootAt(next.CheckedSize)
	if err != nil {
		return false, err
	}
	complete := next.CheckedSize == state.Size
	var refreshErr error
	if complete {
		if refresh && p.LDPEnabled {
			refreshErr = p.promoteLocal(ctx, state, note, previous)
		} else if previous == nil || previous.state != state {
			times, err := p.Source.localTimes(note, state, time.Now())
			if err != nil {
				return false, err
			}
			p.snapshot.Store(&publicSnapshot{
				state:      state,
				note:       bytes.Clone(note),
				promotedAt: times.oldest(),
				local:      &times,
			})
		}
		if snapshot := p.snapshot.Load(); snapshot != nil {
			next.Note = bytes.Clone(snapshot.note)
		}
	}
	// Persist even a valid original note retained after refresh failure. It
	// does not gain freshness: GET independently checks the signed times.
	if next.CheckedSize != record.CheckedSize || next.CheckedRoot != record.CheckedRoot || !bytes.Equal(next.Note, record.Note) {
		store := p.Source.Journal.(localPublicStore)
		if err := store.StoreLocalPublicRecord(ctx, token, next); err != nil {
			return false, errors.Join(refreshErr, err)
		}
	}
	return complete, refreshErr
}

// StoreFencedFamilyPublic preserves the authenticated note after the normal
// v2 publication/refresh path has checked and completed its receipts. Reads
// restore this durable record without signing, remote calls or a clock reset.
func (p *PublicDistribution) StoreFencedFamilyPublic(ctx context.Context, effects effect.Claimer) (bool, error) {
	if p == nil || ctx == nil || !p.Source.Journal.FencedCheckpointsReady() {
		return false, errInput
	}
	journal, ok := p.Source.Journal.(*ledger.NoSQLJournal)
	if !ok {
		return false, errInput
	}
	prior, token, err := journal.LocalPublicRecord(ctx)
	if err != nil {
		return false, err
	}
	snapshot := p.snapshot.Load()
	if snapshot == nil {
		base, found, err := journal.PublicSnapshot()
		if err != nil || !found {
			return false, err
		}
		snapshot = &publicSnapshot{state: base.Proof.Candidate.State, note: base.Note, promotedAt: base.PromotedAt}
	}
	// Check signatures and their own timestamps even when restoring an expired
	// original note for immutable tiles. The GET path separately enforces age.
	if _, err := p.Source.localTimes(snapshot.note, snapshot.state, time.Now()); err != nil {
		return false, err
	}
	if prior.CheckedSize > snapshot.state.Size {
		return false, errInput
	}
	next := ledger.LocalPublicRecord{CheckedSize: snapshot.state.Size, CheckedRoot: snapshot.state.Root, Note: bytes.Clone(snapshot.note)}
	if prior.CheckedSize == next.CheckedSize && prior.CheckedRoot == next.CheckedRoot && bytes.Equal(prior.Note, next.Note) {
		return true, nil
	}
	if err := journal.StoreFencedFamilyPublicRecord(ctx, effects, token, next); err != nil {
		return false, err
	}
	return true, nil
}
