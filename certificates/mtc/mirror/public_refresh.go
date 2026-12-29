// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"encoding/json"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// RefreshPublicCheckpoint reattests the exact latest public checkpoint.
// The original checkpoint signatures remain part of the issuance history.
func (r *Replica) RefreshPublicCheckpoint(refresh effect.PublicRefresh,
	claim effect.Claim, caSignature cosign.Signature,
) ([]byte, error) {
	expected, err := refresh.Claim(claim.Generation, effect.PublicMirrorRefreshKind)
	digest, digestErr := cosign.SignatureDigest(caSignature)
	candidate := refresh.Proof.Candidate
	if err != nil || digestErr != nil || digest != refresh.CASignatureDigest || expected != claim || r == nil || r.state == nil || r.signer == nil ||
		candidate.Origin != r.origin || caSignature.Name != r.caName ||
		caSignature.Timestamp < uint64(refresh.Period) ||
		cosign.Verify(r.caPublic, caSignature, r.origin, 0, candidate.Size, candidate.Root) != nil {
		return nil, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot, found, err := r.PublicSnapshot()
	if err != nil || !found || snapshot.Proof != refresh.Proof ||
		r.VerifyPublicCandidate(candidate) != nil {
		return nil, ErrReplica
	}
	state, err := r.State()
	if err != nil || state != candidate.State {
		return nil, ErrReplica
	}
	var prior effect.Result
	var first bool
	if err := r.writeEffectScope(func(tx, physical database.WriteTransaction) error {
		meta := metaBucket
		if err := checkMirrorMode(tx, true); err != nil {
			return err
		}
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if storedPending != nil {
			return ErrReplica
		}
		var err error
		prior, first, err = r.beginEffect(physical, claim)
		return err
	}); err != nil {
		return nil, err
	}
	if prior.Complete {
		return prior.Bytes, nil
	}
	if !first {
		return nil, effect.ErrUnresolved
	}
	sig, err := r.signCheckpoint(candidate)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(sig)
	if err != nil {
		return nil, err
	}
	if err := r.completeFenced(claim, wire); err != nil {
		return nil, err
	}
	return wire, nil
}
