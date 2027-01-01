// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
)

// ErrValidationExpired rejects a live result whose applicable validity window
// has ended or has not started. An already committed head remains durable.
var ErrValidationExpired = errors.New("mtc trust: live validation outside its validity window")

// generationTimeWindow binds a live decision to all applicable validity bounds.
// It is not an estimate of clock synchronization between machines.
type generationTimeWindow struct {
	start time.Time
	end   time.Time
}

func (window generationTimeWindow) appendTo(tx *database.Tx) error {
	if window.start.IsZero() || !window.start.Before(window.end) {
		return ErrValidationExpired
	}
	// Both the writer's observation and the native clock must lie in the
	// same validity interval. Its width adds no narrower synchronization
	// assumption: any two times in this interval differ by less than its width.
	// The predicate is evaluated after all security comparisons acquired their
	// locks/read set, not at transaction start or before a lock wait.
	tx.AssertServerTimeWindow(window.start, window.end, window.end.Sub(window.start))
	return nil
}

func (window *generationTimeWindow) limitEnd(bound time.Time) {
	if !bound.IsZero() && (window.end.IsZero() || bound.Before(window.end)) {
		window.end = bound
	}
}

func (window *generationTimeWindow) limitStart(bound time.Time) {
	if !bound.IsZero() && (window.start.IsZero() || bound.After(window.start)) {
		window.start = bound
	}
}

// accept is the live decision's conditional transaction, including when the
// head does not advance. Rewriting identical bytes makes optimistic engines
// validate their complete comparison read set at commit. It adds no durable
// record, counter, retry or background completion.
func (domain generationDomain) accept(ctx context.Context, expected generationRaw, window generationTimeWindow) error {
	err := domain.publishWithWindow(ctx, expected, expected, &window)
	if errors.Is(err, database.ErrTimeConditionFailed) {
		return errors.Join(ErrValidationExpired, err)
	}
	if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
		return domain.classifyConflict(ctx, expected, err)
	}
	return err
}

// acceptCurrentAnchor uses the document validated by currentDocument for
// this capture. The shared anchor's bootstrap limits do not describe the
// installed log range, historical heads or revocation ranges.
func (store *GenerationStore) acceptCurrentAnchor(ctx context.Context, before capturedGenerationPair, document TrustGenerationV1, window generationTimeWindow) error {
	current, err := before.current()
	if err != nil {
		return err
	}
	anchor := store.pair.anchor
	anchor.limits = document.recordLimits(current.security.Heads)
	return anchor.accept(ctx, before.anchor, window)
}

// accept rechecks the complete current security record and the live bounds in
// one conditional native transaction. Another log may advance independently;
// any change after this capture is a conflict, not an automatic retry.
func (live *GenerationLiveSubtree) accept(ctx context.Context, leaf *x509.Certificate, allowExpiredLeaf bool) error {
	now := time.Now()
	if err := live.Current(ctx, now); err != nil {
		return err
	}
	before, current, document, err := live.verifier.store.currentDocument(ctx, now)
	if err != nil {
		return err
	}
	if err := live.verifier.checkSecurity(current.security); err != nil {
		return err
	}
	if live.olderBound != nil && *live.olderBound != current.security.head(live.verifier.log) {
		return ErrHeadConflict
	}
	policy, err := live.verifier.policyAt(now)
	if err != nil {
		return err
	}
	window, err := live.decisionWindow(leaf, policy, allowExpiredLeaf)
	if err != nil {
		return err
	}
	return live.verifier.store.acceptCurrentAnchor(ctx, before, document, window)
}

func (live *GenerationLiveSubtree) decisionWindow(leaf *x509.Certificate, policy certificate.GenericTrust, allowExpiredLeaf bool) (generationTimeWindow, error) {
	start, end, err := certificate.VerificationTimeWindow(leaf, policy.Certificate, allowExpiredLeaf)
	if err != nil {
		return generationTimeWindow{}, err
	}
	window := generationTimeWindow{start: live.starts, end: live.expires}
	window.limitStart(start)
	window.limitStart(live.verifier.crlStarts)
	window.limitEnd(end)
	window.limitEnd(time.Unix(live.landmark.ExpiresAt, 0))
	window.limitEnd(live.verifier.expires)
	window.limitEnd(live.verifier.crlExpires)
	return window, nil
}
