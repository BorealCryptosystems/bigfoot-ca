// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// RefreshPublicCheckpoint signs the latest confirmed checkpoint without
// changing the certificate, checkpoint or Guard state. An interrupted local
// signing intent is not an authorization to call the signer again.
func (v *NoSQLView) RefreshPublicCheckpoint(ctx context.Context,
	effects effect.RefreshClaimer, refresh effect.PublicRefresh,
) (Signature, error) {
	if v == nil || v.db == nil || !v.fenced || v.guard == nil || v.signer == nil ||
		ctx == nil || ctx.Err() != nil || nilNoSQLViewStore(effects) {
		return Signature{}, ErrView
	}
	claim, err := refresh.Claim(effects.Generation(), effect.PublicCARefreshKind)
	if err != nil {
		return Signature{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	state, id, err := v.subtreeReference()
	if err != nil || id != refresh.Proof.CandidateID || state != refresh.Proof.Candidate.State {
		return Signature{}, ErrView
	}
	reservation, found, err := v.guard.LookupFenced(ctx, id)
	if err != nil || !found || !reservation.Confirmed || reservation.ID != id ||
		reservation.Candidate != refresh.Proof.Candidate {
		return Signature{}, ErrView
	}
	local, _, found, err := v.readLocalEffect(claim)
	if err != nil {
		return Signature{}, err
	}
	if found {
		wire, complete, err := effects.Result(claim)
		if err != nil || !complete || local.Phase != "complete" || !bytes.Equal(local.Result, wire) {
			return Signature{}, effect.ErrUnresolved
		}
		var sig Signature
		if json.Unmarshal(wire, &sig) != nil || sig.Name != v.signer.PublicName() ||
			sig.Timestamp < uint64(refresh.Period) ||
			Verify(v.signer.Public(), sig, state.Origin, 0, state.Size, state.Root) != nil {
			return Signature{}, ErrView
		}
		return sig, nil
	}
	if err := effects.ClaimRefresh(refresh, claim); err != nil {
		return Signature{}, err
	}
	if err := v.beginLocalEffect(claim); err != nil {
		return Signature{}, err
	}
	now := time.Now().Unix()
	if now < refresh.Period {
		return Signature{}, ErrView
	}
	sig, err := v.signer.Sign(state.Origin, uint64(now), 0, state.Size, state.Root)
	if err != nil {
		return Signature{}, err
	}
	wire, err := json.Marshal(sig)
	if err != nil {
		return Signature{}, err
	}
	if err := v.completeLocalEffect(claim, wire); err != nil {
		return Signature{}, err
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Signature{}, err
	}
	return sig, nil
}
