// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import "crypto/sha256"

const (
	PublicCARefreshKind     byte = 14
	PublicMirrorRefreshKind byte = 15
)

// RefreshClaimer compares the entire confirmed checkpoint in the transaction
// reserving a signature. Generic claims cannot authorize a refresh.
type RefreshClaimer interface {
	Claimer
	ClaimRefresh(PublicRefresh, Claim) error
}

// PublicRefresh ties both independent signing operations to the immutable
// published checkpoint. Period is the start of a scheduling window in Unix
// seconds, not a signature timestamp. Each signer uses its own clock.
type PublicRefresh struct {
	Proof  PublicCheckpointProof
	Period int64
	// The mirror claim also identifies the exact completed CA signature.
	CASignatureDigest [32]byte
}

func (r PublicRefresh) Claim(generation uint64, kind byte) (Claim, error) {
	if generation == 0 || !r.Proof.Valid() || r.Proof.Candidate.Size == 0 ||
		r.Period <= 0 || kind != PublicCARefreshKind && kind != PublicMirrorRefreshKind ||
		(kind == PublicMirrorRefreshKind) != (r.CASignatureDigest != [32]byte{}) {
		return Claim{}, ErrInvalid
	}
	digest, err := PayloadDigest(kind, struct {
		Generation uint64
		Refresh    PublicRefresh
	}{
		Generation: generation,
		Refresh:    r,
	})
	if err != nil {
		return Claim{}, err
	}
	return Claim{
		Generation: generation,
		Kind:       kind,
		ID:         sha256.Sum256(append([]byte("bigfoot-ca/mtc-public-refresh/v1\x00"), digest[:]...)),
		Digest:     digest,
	}, nil
}
