// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"math"
	"sort"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// GenerationLiveEvidenceV1 contains one externally selected active landmark
// and the proofs for all its canonical roots. The distribution channel must
// authenticate the complete listing and select the first containing landmark.
// These bytes supply no trust independently of the pinned generation.
type GenerationLiveEvidenceV1 struct {
	FormatVersion uint8
	Instance      [32]byte
	PolicyVersion uint64
	Digest        [32]byte
	Landmark      certificate.GenericLandmark
	Log           GenerationLogEvidence
}

type generationCheckpointFreshness struct {
	maxAge     time.Duration
	futureSkew time.Duration
	expires    time.Time
}

func (fresh *generationCheckpointFreshness) include(timestamp uint64, now time.Time) error {
	if fresh.maxAge <= 0 || fresh.futureSkew < 0 || timestamp == 0 || timestamp > math.MaxInt64 {
		return ErrState
	}
	signed := time.Unix(int64(timestamp), 0)
	if signed.Before(now.Add(-fresh.maxAge)) || signed.After(now.Add(fresh.futureSkew)) {
		return ErrState
	}
	expires := signed.Add(fresh.maxAge)
	if fresh.expires.IsZero() || expires.Before(fresh.expires) {
		fresh.expires = expires
	}
	return nil
}

// AcquireSubtree validates fresh signatures from the full generation quorum,
// destination continuity and every root of the selected landmark. It advances
// only the durable checkpoint head, never the policy or its retained set.
// A normal usage handle is required; inspection cannot acquire. On an
// interrupted pair it refuses without completing or retrying publication.
// maxAge and futureSkew are the explicitly selected transport's bounds.
func (view *GenerationVerifier) AcquireSubtree(ctx context.Context, evidenceBytes []byte,
	maxAge, futureSkew time.Duration, now time.Time,
) (*GenerationLiveSubtree, error) {
	if view == nil || view.store == nil || maxAge <= 0 || futureSkew < 0 ||
		view.store.access != generationUse && view.store.access != generationAdmin {
		return nil, ErrState
	}
	if err := view.Current(ctx, now); err != nil {
		return nil, err
	}
	before, current, document, err := view.store.currentDocument(ctx, now)
	if err != nil {
		return nil, err
	}
	if current.security.Version != view.security.Version || current.security.Digest != view.security.Digest {
		return nil, ErrGenerationChanged
	}
	switch document.Distribution {
	case "c2sp-private", "c2sp-public", "ldp-amendment-v1":
	default:
		return nil, ErrState
	}
	var proof GenerationLiveEvidenceV1
	if err := decodeCanonicalGenerationJSON(evidenceBytes, view.store.pair.configuration.maxPolicy, &proof); err != nil {
		return nil, err
	}
	if proof.FormatVersion != 1 || proof.Instance != current.security.Identity || proof.PolicyVersion != current.security.Version ||
		proof.Digest != current.security.Digest || proof.Log.Number != view.log ||
		!now.Before(time.Unix(proof.Landmark.ExpiresAt, 0)) {
		return nil, ErrState
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, err
	}
	policy.Landmarks = []certificate.GenericLandmark{proof.Landmark}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	next := current.security
	next.Heads = append([]generationHead(nil), current.security.Heads...)
	index := sort.Search(len(next.Heads), func(i int) bool { return next.Heads[i].Log >= view.log })
	var previous *generationHead
	if index < len(next.Heads) && next.Heads[index].Log == view.log {
		previous = &next.Heads[index]
	}
	freshness := generationCheckpointFreshness{maxAge: maxAge, futureSkew: futureSkew}
	head, err := verifyGenerationLogEvidenceAt(ctx, document,
		GenerationLog{Number: view.log, Retained: []certificate.GenericLandmark{proof.Landmark}},
		proof.Log, previous, now, false, &freshness)
	if err != nil {
		return nil, err
	}
	if freshness.expires.IsZero() || !now.Before(freshness.expires) {
		return nil, ErrState
	}
	if previous != nil {
		next.Heads[index] = head
	} else {
		next.Heads = append(next.Heads, generationHead{})
		copy(next.Heads[index+1:], next.Heads[index:])
		next.Heads[index] = head
	}
	prepared := PreparedGeneration{pair: view.store.pair, before: before, security: next, payload: current.policy.Payload}
	if err := prepared.configureLimits(document); err != nil {
		return nil, err
	}
	if !equalGenerationHeads(current.security.Heads, next.Heads) {
		if err := prepared.checkCapacity(); err != nil {
			return nil, err
		}
		if err := prepared.pair.publish(ctx, before, next, current.policy.Payload); err != nil {
			return nil, err
		}
	}
	result := &GenerationLiveSubtree{verifier: view, landmark: proof.Landmark, expires: freshness.expires}
	if err := result.Current(ctx, now); err != nil {
		return nil, err
	}
	return result, nil
}
