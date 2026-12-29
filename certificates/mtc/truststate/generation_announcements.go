// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// GenerationAnnouncement is an owned snapshot for one TLS negotiation. IDs
// name only retained, unexpired landmarks in the selected log. No group ID is
// inferred: an active distribution list is not evidence for omitted subtrees.
// The version and digest identify the policy, not independent validation proof.
type GenerationAnnouncement struct {
	Version        uint64
	Digest         [32]byte
	CAID           []byte
	LogNumber      uint16
	TrustAnchorIDs [][]byte
}

// Announcement derives exact trust anchor IDs from this live verifier. It
// performs no acquisition or mutation. The caller must use the same verifier
// for subsequent peer validation; a policy change invalidates that verifier.
// Before using a snapshot retained across other work, recheck Current with
// the actual validation time. A stale snapshot must never authorize a peer.
func (view *GenerationVerifier) Announcement(ctx context.Context, now time.Time) (GenerationAnnouncement, error) {
	snapshot, err := view.Snapshot(ctx, now)
	if err != nil {
		return GenerationAnnouncement{}, err
	}
	landmarks, err := view.RetainedLandmarks(ctx, now)
	if err != nil {
		return GenerationAnnouncement{}, err
	}
	result := GenerationAnnouncement{
		Version:        snapshot.Version,
		Digest:         snapshot.Digest,
		CAID:           snapshot.Document.Instance.CAID,
		LogNumber:      view.log,
		TrustAnchorIDs: make([][]byte, 0, len(landmarks)),
	}
	for _, landmark := range landmarks {
		id, err := certificate.LandmarkTrustAnchorID(result.CAID, view.log, landmark.Number)
		if err != nil {
			return GenerationAnnouncement{}, err
		}
		result.TrustAnchorIDs = append(result.TrustAnchorIDs, id)
	}
	if err := view.Current(ctx, now); err != nil {
		return GenerationAnnouncement{}, err
	}
	return result, nil
}
