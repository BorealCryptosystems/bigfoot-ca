// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/x509"
	"errors"
	"math"
	"reflect"
	"sort"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// GenerationLiveEvidenceV1 contains one externally selected active landmark
// and the proofs for all its canonical roots. The distribution channel must
// authenticate the complete listing and select the first containing landmark.
// These bytes supply no trust independently of the pinned generation.
type GenerationLiveEvidenceV1 struct {
	FormatVersion uint8
	Source        string `json:",omitempty"`
	Instance      [32]byte
	PolicyVersion uint64
	Digest        [32]byte
	Landmark      certificate.GenericLandmark
	Log           GenerationLogEvidence
}

type generationCheckpointFreshness struct {
	older      bool
	maxAge     time.Duration
	futureSkew time.Duration
	expires    time.Time
	starts     time.Time
}

func (fresh *generationCheckpointFreshness) include(timestamp uint64, now time.Time) error {
	if fresh.maxAge <= 0 || fresh.futureSkew < 0 || timestamp == 0 || timestamp > math.MaxInt64 {
		return ErrState
	}
	signed := time.Unix(int64(timestamp), 0)
	if !signed.After(now.Add(-fresh.maxAge)) || signed.After(now.Add(fresh.futureSkew)) {
		return ErrState
	}
	starts := signed.Add(-fresh.futureSkew)
	if fresh.starts.IsZero() || starts.After(fresh.starts) {
		fresh.starts = starts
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
// now is the initial validation time. Durable engagement and final acceptance
// use the native transaction clock; an earlier caller time cannot extend them.
func (view *GenerationVerifier) AcquireSubtree(ctx context.Context, evidenceBytes []byte,
	maxAge, futureSkew time.Duration, now time.Time,
) (*GenerationLiveSubtree, error) {
	return view.acquireSubtree(ctx, evidenceBytes, nil, maxAge, futureSkew, now)
}

// AcquireSubtreeAtHead binds network acquisition to the exact head captured
// before the request. An absent head is represented by the requested log,
// size zero and merkle.EmptyHash(). Only a fresh comparison can admit a concurrent advance.
func (view *GenerationVerifier) AcquireSubtreeAtHead(ctx context.Context, evidenceBytes []byte,
	expected GenerationHead, maxAge, futureSkew time.Duration, now time.Time,
) (*GenerationLiveSubtree, error) {
	if expected.Log == 0 || expected.Size > merkle.MaxTreeSize || expected.Size == 0 && expected.Root != merkle.EmptyHash() {
		return nil, ErrState
	}
	return view.acquireSubtree(ctx, evidenceBytes, &expected, maxAge, futureSkew, now)
}

type admissionMode uint8

const (
	admitSubtree admissionMode = iota
	admitReference
	previewReference
	admitOlder
)

func (view *GenerationVerifier) acquireSubtree(ctx context.Context, data []byte, expected *GenerationHead, age, skew time.Duration, now time.Time) (*GenerationLiveSubtree, error) {
	for attempt := 0; ; attempt++ {
		live, err := view.admit(ctx, data, expected, age, skew, now, admitSubtree, nil, attempt)
		if !retryAdmission(err) || attempt+1 >= admissionAttempts {
			return live, err
		}
	}
}

func (view *GenerationVerifier) admit(ctx context.Context, evidenceBytes []byte,
	expected *GenerationHead, maxAge, futureSkew time.Duration, now time.Time, mode admissionMode, outcome *CheckpointSubmission, attempt int,
) (*GenerationLiveSubtree, error) {
	if mode == admitReference && outcome == nil || view == nil || view.store == nil || maxAge <= 0 || futureSkew < 0 ||
		view.store.access != generationUse && view.store.access != generationAdmin && (mode != previewReference || view.store.access != generationInspect) {
		return nil, ErrState
	}
	if err := view.validAt(now); err != nil {
		return nil, err
	}
	before, current, document, err := view.store.currentDocument(ctx, now)
	if err != nil {
		return nil, err
	}
	if current.security.Version != view.security.Version || current.security.Digest != view.security.Digest {
		return nil, ErrGenerationChanged
	}
	if err := view.checkBindings(current.security); err != nil {
		return nil, err
	}
	if current.security.logState(view.log).Conflict.Size != 0 {
		// The freeze prevents acceptance, but an already delivered and
		// authenticated third opinion must constrain independent recovery.
		if mode == previewReference {
			return nil, ErrDivergence
		}
		return nil, view.observeFrozen(ctx, before, current, document, evidenceBytes, mode, maxAge, futureSkew, attempt)
	}
	var proof GenerationLiveEvidenceV1
	if err := decodeCanonicalGenerationJSON(evidenceBytes, view.store.pair.configuration.maxPolicy, &proof); err != nil {
		return nil, err
	}
	if proof.Source == "" && document.Continuity == nil {
		proof.Source = document.Distribution
	}
	if !document.AllowsSource(proof.Source) || (proof.Source == "ldp-amendment-v3") != (proof.Log.LDP != nil) {
		return nil, ErrState
	}
	referenceOnly := mode == admitReference || mode == previewReference
	if referenceOnly {
		if document.Continuity == nil || proof.Source != "files" || !reflect.DeepEqual(proof.Landmark, certificate.GenericLandmark{}) || len(proof.Log.Subtrees) > 0 {
			return nil, ErrState
		}
	} else if proof.Source != "c2sp-private" && proof.Source != "c2sp-public" && proof.Source != "ldp-amendment-v3" {
		return nil, ErrState
	}
	if proof.FormatVersion != 1 || proof.Instance != current.security.Identity || proof.PolicyVersion != current.security.Version ||
		proof.Digest != current.security.Digest || proof.Log.Number != view.log {
		return nil, ErrState
	}
	// A malformed landmark or a bad proof cannot conceal an authenticated
	// conflicting root. Inspect the opinion before any subtree decision.
	if document.Continuity != nil {
		if c, found := current.security.logState(view.log).conflictsWith(proof.Log, view.security.head(view.log)); found {
			bounds := document.freshness(proof.Source)
			bounds.maxAge = min(maxAge, bounds.maxAge)
			bounds.futureSkew = min(futureSkew, bounds.futureSkew)
			if err := authenticateGenerationTarget(ctx, document, proof.Log, now, &bounds); err != nil {
				return nil, err
			}
			if mode == previewReference {
				return nil, ErrDivergence
			}
			return nil, view.reportConflict(ctx, before, current, document, c, bounds, attempt)
		}
	}
	if !referenceOnly && !now.Before(time.Unix(proof.Landmark.ExpiresAt, 0)) {
		return nil, ErrState
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, err
	}
	log := GenerationLog{Number: view.log}
	if !referenceOnly {
		log.Retained = []certificate.GenericLandmark{proof.Landmark}
		policy.Landmarks = []certificate.GenericLandmark{proof.Landmark}
		if err := policy.Validate(); err != nil {
			return nil, err
		}
	}
	next := current.security
	next.Heads = append([]generationHead(nil), current.security.Heads...)
	index := sort.Search(len(next.Heads), func(i int) bool { return next.Heads[i].Log >= view.log })
	var previous *generationHead
	if index < len(next.Heads) && next.Heads[index].Log == view.log {
		previous = &next.Heads[index]
	}
	if expected != nil {
		if *expected != view.security.head(view.log) {
			return nil, ErrHeadConflict
		}
	}
	freshness := generationCheckpointFreshness{maxAge: maxAge, futureSkew: futureSkew}
	if document.Continuity != nil {
		bounds := document.freshness(proof.Source)
		freshness.maxAge = min(freshness.maxAge, bounds.maxAge)
		freshness.futureSkew = min(freshness.futureSkew, bounds.futureSkew)
	}
	older := mode == admitOlder
	if older {
		if document.Continuity == nil || !document.Continuity.AllowOlderCertificate || previous == nil || proof.Log.Size >= previous.Size {
			return nil, ErrOlderCheckpoint
		}
		freshness.older = true
	}
	// A competing writer may have accepted the same target. A redundant
	// direct proof still has to verify against this view's original head.
	captured := view.security.head(view.log)
	if document.Continuity != nil && previous != nil && captured.Size > 0 {
		if previous.Size == proof.Log.Size && previous.Root == proof.Log.Root &&
			captured.Size < previous.Size && len(proof.Log.PreviousConsistency) != 0 && proof.Log.Partition == nil {
			if !merkle.VerifyConsistency(proof.Log.Size, 0, captured.Size, proof.Log.PreviousConsistency, captured.Root, proof.Log.Root) {
				return nil, ErrContinuityProof
			}
			proof.Log.PreviousConsistency = nil
		}

	}
	head, err := verifyGenerationLogEvidenceAt(ctx, document,
		log,
		proof.Log, previous, now, false, &freshness)
	if errors.Is(err, ErrDivergence) && previous != nil && mode != previewReference {
		return nil, view.reportConflict(ctx, before, current, document, HeadConflict{Size: previous.Size, First: previous.Root, Second: proof.Log.Root}, freshness, attempt)
	}
	if err != nil {
		return nil, err
	}
	if freshness.expires.IsZero() || !now.Before(freshness.expires) {
		return nil, ErrState
	}
	if mode == previewReference {
		if !time.Now().Before(freshness.expires) {
			return nil, ErrValidationExpired
		}
		return nil, view.Current(ctx, time.Now())
	}
	if older {
		bound := current.security.head(view.log)
		return &GenerationLiveSubtree{verifier: view, landmark: proof.Landmark, expires: freshness.expires, starts: freshness.starts, olderBound: &bound, observedMetadata: true}, nil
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
	window := generationTimeWindow{start: freshness.starts, end: freshness.expires}
	window.limitEnd(view.expires)
	if !referenceOnly {
		window.limitEnd(time.Unix(proof.Landmark.ExpiresAt, 0))
	}
	window.limitStart(view.crlStarts)
	window.limitEnd(view.crlExpires)
	advanced := !equalGenerationHeads(current.security.Heads, next.Heads)
	if advanced {
		if err := prepared.checkCapacity(); err != nil {
			return nil, err
		}
		if err := prepared.pair.publishWithWindow(ctx, before, next, current.policy.Payload, &window); err != nil {
			if !errors.Is(err, ErrGenerationObservationFailed) {
				return nil, err
			}
			// Both writes completed. A stable observation of the committed
			// pair or a compatible advance still requires clock acceptance.
			if outcome != nil {
				*outcome = HeadAdvanced
			}
			if !errors.Is(err, ErrHeadConflict) {
				return nil, errors.Join(ErrHeadAdvanced, err)
			}
			if check := view.acceptSuccessor(ctx, next, window); check != nil {
				return nil, errors.Join(ErrHeadAdvanced, err, check)
			}
		}
	} else if err := prepared.pair.anchor.accept(ctx, before.anchor, window); err != nil {
		return nil, err
	}
	if referenceOnly {
		// Report only the outcome of this atomic acceptance. A later read
		// could observe a different writer's publication.
		if advanced {
			*outcome = HeadAdvanced
		} else {
			*outcome = HeadConfirmedSameSize
		}
		return nil, nil
	}
	result := &GenerationLiveSubtree{advanced: advanced, verifier: view, landmark: proof.Landmark, expires: freshness.expires, starts: freshness.starts, observedMetadata: proof.Source == "ldp-amendment-v3"}
	if err := result.current(ctx, time.Now()); err != nil {
		if advanced {
			return nil, errors.Join(ErrGenerationObservationFailed, ErrHeadAdvanced, err)
		}
		return nil, err
	}
	return result, nil
}

// PreviewCheckpoint validates a file package without modifying either store.
// Submission repeats all checks against current durable state.
func (view *GenerationVerifier) PreviewCheckpoint(ctx context.Context, data []byte) error {
	_, err := view.admit(ctx, data, nil, 24*time.Hour, time.Hour, time.Now().UTC(), previewReference, nil, 0)
	return err
}

// VerifyOlderRelative discards the temporary roots after checking this leaf.
// It cannot return an acquisition handle or announce new trusted material.
func (view *GenerationVerifier) VerifyOlderRelative(ctx context.Context, data, der []byte) (*x509.Certificate, error) {
	live, err := view.admit(ctx, data, nil, 24*time.Hour, time.Hour, time.Now().UTC(), admitOlder, nil, 0)
	if err != nil {
		return nil, err
	}
	return live.VerifyRelative(ctx, der, time.Now().UTC())
}

// acceptSuccessor only observes the pair and checks its native clock.
// Never resubmit the evidence after a known successful publication.
func (view *GenerationVerifier) acceptSuccessor(ctx context.Context, committed generationSecurity, window generationTimeWindow) error {
	before, current, document, err := view.store.currentDocument(ctx, time.Now())
	if err != nil {
		return err
	}
	bound := *view
	bound.security = committed
	if err := bound.checkSecurity(current.security); err != nil {
		return err
	}
	return view.store.acceptCurrentAnchor(ctx, before, document, window)
}
