// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
)

type latestGuard interface {
	Latest(context.Context) (guard.Reservation, bool, error)
}

// Local reattestation never reserves another checkpoint or changes the
// original signature. The caller holds the view lock through signing.
func signConfirmed(ctx context.Context, reader GuardReader, signer *Signer,
	expected, current checkpoint.State, id [32]byte,
) (Signature, error) {
	latest, ok := reader.(latestGuard)
	if !ok || expected != current || expected.Size == 0 || ctx == nil || ctx.Err() != nil {
		return Signature{}, ErrView
	}
	reservation, found, err := latest.Latest(ctx)
	if err != nil {
		return Signature{}, err
	}
	if !found || !reservation.Confirmed || reservation.ID != id ||
		reservation.Candidate.State != current || !validPreparedCandidate(id, reservation.Candidate) || ctx.Err() != nil {
		return Signature{}, ErrView
	}
	now := time.Now().Unix()
	if now <= 0 {
		return Signature{}, ErrView
	}
	return signer.Sign(current.Origin, uint64(now), 0, current.Size, current.Root)
}

// RefreshLocalCheckpoint only attests the current, confirmed local head.
func (v *NoSQLView) RefreshLocalCheckpoint(ctx context.Context, expected checkpoint.State) (Signature, error) {
	if v == nil || v.fenced || v.db == nil {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	state, id, err := v.subtreeReference()
	if err != nil {
		return Signature{}, err
	}
	return signConfirmed(ctx, v.localGuard, v.signer, expected, state, id)
}

// RefreshLocalCheckpoint retains the original bbolt checkpoint and identity.
func (v *View) RefreshLocalCheckpoint(ctx context.Context, expected checkpoint.State) (Signature, error) {
	if v == nil || v.fenced || v.db == nil {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	state, id, err := v.fencedSubtreeReference()
	if err != nil {
		return Signature{}, err
	}
	return signConfirmed(ctx, v.guard, v.signer, expected, state, id)
}
