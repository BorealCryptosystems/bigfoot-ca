// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/x509"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// ConflictPrefixProof binds a single prefix to H, N, then each distinct
// disputed view in first-observed order. Skip duplicate endpoints and
// equal sizes. PMaxPath links the shorter to the longer of P and the
// retained Pmax when they differ in size and both extend H.
type ConflictPrefixProof struct {
	Prefix   GenerationHead
	Paths    [][]merkle.Hash
	PMaxPath []merkle.Hash `json:",omitempty"`
}

// ConflictCertificateEvidenceV1 accompanies exactly one certificate. The
// ordinary target and subtree proofs retain their original channel rules.
// AtEnd, when supplied alongside a longer prefix, must prove precisely the
// end of the certificate subtree. No policy grant is accepted in this input.
type ConflictCertificateEvidenceV1 struct {
	Evidence GenerationLiveEvidenceV1
	ConflictPrefixProof
	AtEnd *ConflictPrefixProof `json:",omitempty"`
}

// ConflictCertificateResult identifies an exceptional certificate-only
// decision. Prefix is evidence for this result only, never a new checkpoint.
type ConflictCertificateResult struct {
	Certificate *x509.Certificate
	Conflict    bool
	Prefix      GenerationHead
}

// VerifyConflictRelative is the only exception to the per-log freeze.
// Supply canonical JSON for ConflictCertificateEvidenceV1. Only the
// installed, independently approved generation can enable the operation.
// No verifier, reusable trust or recovery authorization escapes this call.
func (store *GenerationStore) VerifyConflictRelative(ctx context.Context, logNumber uint16, crlDER, evidenceBytes, der []byte) (*ConflictCertificateResult, error) {
	if store == nil || logNumber == 0 || store.access != generationUse && store.access != generationAdmin {
		return nil, ErrState
	}
	now := time.Now().UTC()
	before, current, d, err := store.currentDocument(ctx, now)
	if err != nil {
		return nil, err
	}
	if !d.Continuity.PermitsConflictCertificate() {
		return nil, ErrDivergence
	}
	view, err := store.boundVerifier(current, d, logNumber, crlDER, now)
	if err != nil {
		return nil, err
	}
	var input ConflictCertificateEvidenceV1
	if err := decodeCanonicalGenerationJSON(evidenceBytes, store.pair.configuration.maxPolicy, &input); err != nil {
		return nil, err
	}
	return view.checkConflictLeaf(ctx, before, current, d, input, der, now)
}

// checkConflictLeaf requires a locally approved exception and a fresh,
// coherent capture. It never hands out the internal verifier or live roots.
func (v *GenerationVerifier) checkConflictLeaf(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, input ConflictCertificateEvidenceV1, der []byte, now time.Time) (*ConflictCertificateResult, error) {
	if err := v.validAt(now); err != nil {
		return nil, err
	}
	if err := v.checkBindings(current.security); err != nil {
		return nil, err
	}
	h := current.security.logState(v.log)
	if h.Size == 0 || h.Incomplete || h.Conflict.Size == 0 || !d.Continuity.PermitsConflictCertificate() {
		return nil, ErrDivergence
	}
	proof := input.Evidence
	if proof.FormatVersion != 1 || proof.Instance != current.security.Identity || proof.PolicyVersion != current.security.Version ||
		proof.Digest != current.security.Digest || proof.Log.Number != v.log || !d.AllowsSource(proof.Source) ||
		(proof.Source == "ldp-amendment-v3") != (proof.Log.LDP != nil) {
		return nil, ErrState
	}
	switch proof.Source {
	case "ldp-amendment-v3", "c2sp-public", "c2sp-private":
	default:
		return nil, ErrState
	}
	f := d.freshness(proof.Source)
	o, err := qualify(ctx, d, proof.Log, now, f)
	if err != nil {
		return nil, err
	}
	if !h.containsPosition(o.GenerationHead) || o.stale {
		if err := v.compareOne(ctx, before, current, d, proof.Log, now, f, false, 0); err != nil {
			return nil, err
		}
	}
	if err := authenticateGenerationTarget(ctx, d, proof.Log, now, &f); err != nil {
		return nil, err
	}
	if f.expires.IsZero() || !now.Before(f.expires) || !now.Before(time.Unix(proof.Landmark.ExpiresAt, 0)) ||
		len(proof.Log.PreviousConsistency) != 0 || proof.Log.Partition != nil || proof.Landmark.Size > proof.Log.Size {
		return nil, ErrState
	}
	policy, err := v.policyAt(now)
	if err != nil {
		return nil, err
	}
	policy.Landmarks = []certificate.GenericLandmark{proof.Landmark}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if err := verifyGenerationSubtreePaths(GenerationLog{Number: v.log, Retained: policy.Landmarks}, proof.Log); err != nil {
		return nil, err
	}
	leaf, selection, err := certificate.VerifyLandmarkRelativeWithPolicy(der, policy)
	if err != nil {
		return nil, err
	}
	n := GenerationHead{Log: v.log, Size: proof.Log.Size, Root: proof.Log.Root}
	chosen := input.ConflictPrefixProof
	if exact := input.AtEnd; exact != nil {
		if exact.Prefix.Size != selection.Interval.End || exact.Prefix.Size >= chosen.Prefix.Size {
			return nil, ErrContinuityProof
		}
		chosen = *exact
	}
	if err := verifyCommonPrefix(h, n, chosen.Prefix, selection.Interval.End, chosen.Paths); err != nil {
		return nil, err
	}
	if !h.verifyObligation(chosen.Prefix, chosen.PMaxPath) {
		return nil, ErrContinuityProof
	}
	live := GenerationLiveSubtree{verifier: v, landmark: proof.Landmark, starts: f.starts, expires: f.expires}
	window, err := live.decisionWindow(leaf, policy, false)
	if err != nil {
		return nil, err
	}
	if chosen.Prefix.Size > max(h.Size, h.PMax.Size) {
		// Recording the stronger recovery obligation precedes any success. It
		// never changes the head or the evidence that originally established it.
		next := current.security
		next.Heads = slices.Clone(next.Heads)
		for i := range next.Heads {
			if next.Heads[i].Log == v.log {
				next.Heads[i].PMax = chosen.Prefix
				break
			}
		}
		limits := d.recordLimits(next.Heads)
		need, err := limits.viewCapacity(next.Heads)
		minimum, _ := limits.maxBytes()
		if err != nil || need > max(minimum, v.store.pair.anchor.maxPolicy) {
			return nil, ErrLimit
		}
		prepared := PreparedGeneration{pair: v.store.pair, before: before, security: next, payload: current.policy.Payload}
		if err := prepared.configureLimits(d); err != nil {
			return nil, err
		}
		if err := prepared.pair.publishWithWindow(ctx, before, next, current.policy.Payload, &window); err != nil {
			return nil, err
		}
	} else if err := v.store.acceptCurrentAnchor(ctx, before, d, window); err != nil {
		return nil, err
	}
	return &ConflictCertificateResult{Certificate: leaf, Conflict: true, Prefix: chosen.Prefix}, nil
}
