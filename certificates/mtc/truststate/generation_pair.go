// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var (
	// ErrPreparationStale reports an anchor transaction conflict before any
	// writes from that transaction committed. There is no automatic retry.
	ErrPreparationStale = errors.New("mtc trust: prepared generation is stale")
	// ErrGenerationObservationFailed means both writes returned success, but
	// the final observation failed. Inspect current state; do not replay or infer
	// that an administrative completion is required from this marker alone.
	ErrGenerationObservationFailed = errors.New("GENERATION_OBSERVATION_FAILED: writes completed; current state unavailable")

	// ErrGenerationIncomplete requires explicit administrative application of
	// the exact anchored generation; ordinary readers never finish it.
	ErrGenerationIncomplete     = errors.New("mtc trust: generation installation incomplete")
	ErrGenerationPolicyMismatch = errors.New("mtc trust: generation policy differs between domains")
	ErrGenerationHeadMismatch   = errors.New("mtc trust: generation checkpoint differs between domains")
	ErrGenerationCRLMismatch    = errors.New("mtc trust: generation CRL differs between domains")
	ErrGenerationUninitialized  = errors.New("mtc trust: generation is not initialized")
)

type generationPair struct {
	configuration generationDomain
	anchor        generationDomain
}

// Captured states are owned observations. They are not proof that the policy
// roots satisfy its cosigner requirements; only preparation establishes that.
type generationPairStatus interface{ generationPairStatus() }
type generationEmpty struct{}
type generationCurrent struct {
	security generationSecurity
	policy   Snapshot
}
type generationInterrupted struct {
	security generationSecurity
	policy   Snapshot
	cause    error
}

func (generationEmpty) generationPairStatus()       {}
func (generationCurrent) generationPairStatus()     {}
func (generationInterrupted) generationPairStatus() {}

type capturedGenerationPair struct {
	configuration generationRaw
	anchor        generationRaw
	status        generationPairStatus
}

func (pair generationPair) validate() error {
	if pair.configuration.role != generationConfiguration || pair.anchor.role != generationAnchor ||
		pair.configuration.identity != pair.anchor.identity || pair.configuration.maxPolicy != pair.anchor.maxPolicy ||
		pair.configuration.limits != pair.anchor.limits {
		return ErrState
	}
	if _, err := pair.configuration.valueLimits(); err != nil {
		return err
	}
	if _, err := pair.anchor.valueLimits(); err != nil {
		return err
	}
	return nosql.ValidateDistinctSameDriverHandles(pair.configuration.db, pair.anchor.db)
}

func (pair generationPair) capture(ctx context.Context) (capturedGenerationPair, error) {
	var captured capturedGenerationPair
	if err := pair.validate(); err != nil {
		return captured, err
	}
	config, _, err := pair.configuration.capture(ctx)
	if err != nil {
		return captured, err
	}
	anchor, _, err := pair.anchor.capture(ctx)
	if err != nil {
		return captured, err
	}
	captured.configuration, captured.anchor = config, anchor
	configEmpty := config[generationPolicyField] == nil && config[generationSecurityField] == nil
	anchorEmpty := anchor[generationPolicyField] == nil && anchor[generationSecurityField] == nil
	if err := pair.configuration.validateMarkers(config, configEmpty); err != nil {
		return capturedGenerationPair{}, err
	}
	if err := pair.anchor.validateMarkers(anchor, anchorEmpty); err != nil {
		return capturedGenerationPair{}, err
	}
	if anchorEmpty {
		if !configEmpty {
			return capturedGenerationPair{}, ErrState
		}
		captured.status = generationEmpty{}
		return captured, nil
	}
	anchorSecurity, anchorPolicy, err := pair.anchor.decodeComplete(anchor)
	if err != nil {
		return capturedGenerationPair{}, err
	}
	if configEmpty {
		captured.status = generationInterrupted{security: anchorSecurity, policy: anchorPolicy, cause: ErrGenerationPolicyMismatch}
		return captured, nil
	}
	configSecurity, configPolicy, err := pair.configuration.decodeComplete(config)
	if err != nil {
		return capturedGenerationPair{}, err
	}
	anchorLimits := generationRecordLimits{MaxHeads: max(1, len(anchorSecurity.Heads)), MaxRanges: len(anchorSecurity.Ranges)}
	if err := generationPreservesFloor(configSecurity, anchorSecurity, anchorLimits); err != nil && !interruptedRecovery(configSecurity, anchorSecurity, anchorLimits) {
		return capturedGenerationPair{}, err
	}
	if bytes.Equal(config[generationSecurityField], anchor[generationSecurityField]) {
		captured.status = generationCurrent{security: configSecurity, policy: configPolicy}
		return captured, nil
	}
	var cause error
	if configSecurity.Version != anchorSecurity.Version || configSecurity.Digest != anchorSecurity.Digest {
		cause = ErrGenerationPolicyMismatch
	}
	if !equalGenerationHeads(configSecurity.Heads, anchorSecurity.Heads) {
		cause = errors.Join(cause, ErrGenerationHeadMismatch)
	}
	if !equalGenerationCRL(configSecurity.CRL, anchorSecurity.CRL) {
		cause = errors.Join(cause, ErrGenerationCRLMismatch)
	}
	if cause == nil {
		return capturedGenerationPair{}, ErrState
	}
	captured.status = generationInterrupted{security: anchorSecurity, policy: anchorPolicy, cause: cause}
	return captured, nil
}

func (captured capturedGenerationPair) current() (generationCurrent, error) {
	switch status := captured.status.(type) {
	case generationCurrent:
		return status, nil
	case generationInterrupted:
		return generationCurrent{}, errors.Join(ErrGenerationIncomplete, status.cause)
	case generationEmpty:
		return generationCurrent{}, ErrGenerationUninitialized
	default:
		return generationCurrent{}, ErrState
	}
}

func equalGenerationHeads(first, second []generationHead) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if !first[i].same(second[i]) {
			return false
		}
	}
	return true
}

func equalGenerationCRL(first, second *generationCRL) bool {
	if first == nil || second == nil {
		return first == nil && second == nil
	}
	return *first == *second
}

func equalGenerationRaw(first, second generationRaw) bool {
	for i := range first {
		if !bytes.Equal(first[i], second[i]) {
			return false
		}
	}
	return true
}

// publish is internal to administrative application and validated security
// advances. Only an explicit application may enable local schema creation;
// this method neither validates roots nor retries a transaction.
// Both target records are checked before writing either restoration domain.
func (pair generationPair) publish(ctx context.Context, before capturedGenerationPair, security generationSecurity, payload []byte) error {
	return pair.publishWithWindow(ctx, before, security, payload, nil)
}

func (pair generationPair) publishWithWindow(ctx context.Context, before capturedGenerationPair, security generationSecurity, payload []byte, window *generationTimeWindow) error {
	if err := database.ValidateContextGet(ctx); err != nil {
		return err
	}
	if err := pair.validate(); err != nil {
		return err
	}
	anchor, err := pair.anchor.encodeComplete(security, payload)
	if err != nil {
		return err
	}
	config, err := pair.configuration.encodeComplete(security, payload)
	if err != nil {
		return err
	}
	if before.status == nil {
		return ErrState
	}
	for _, item := range []struct {
		domain generationDomain
		raw    generationRaw
	}{
		{domain: pair.anchor, raw: before.anchor},
		{domain: pair.configuration, raw: before.configuration},
	} {
		if item.raw[generationPolicyField] == nil && item.raw[generationSecurityField] == nil {
			if err := item.domain.validateMarkers(item.raw, true); err != nil {
				return err
			}
			continue
		}
		old, _, err := item.domain.decodeComplete(item.raw)
		if err != nil {
			return err
		}
		if err := approvedGenerationFloor(old, security, item.domain.limits, item.domain.resolution); err != nil {
			return err
		}
	}
	if err := pair.anchor.publishWithWindow(ctx, before.anchor, anchor, window); err != nil {
		var preflight generationBeforeWriteError
		if errors.As(err, &preflight) {
			return err
		}
		// These nosql refusals are produced before commit (validation, unavailable
		// handle, or rolled-back unsupported operation), not lost acknowledgements.
		if errors.Is(err, database.ErrTransactionAborted) && !errors.Is(err, database.ErrTransactionConflict) && !errors.Is(err, database.ErrCompareFailed) && !errors.Is(err, database.ErrTimeConditionFailed) {
			return err
		}
		if errors.Is(err, database.ErrTransactionNotStarted) || errors.Is(err, database.ErrInvalidTransaction) || errors.Is(err, database.ErrTransactionClosed) || errors.Is(err, database.ErrOpNotSupported) {
			return err
		}

		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
			if window != nil {
				return pair.anchor.classifyConflict(ctx, before.anchor, err)
			}
			return errors.Join(ErrPreparationStale, err)
		}
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return errors.Join(ErrValidationExpired, err)
		}
		return pair.uncertain(ctx, pair.anchor, anchor, err)
	}
	// Completion reproduces exactly the state whose anchor already committed.
	// Application expiry is not a new veto between the two writes. Ordinary
	// cancellation, comparison and I/O errors still propagate without replay.
	if err := pair.configuration.publish(ctx, before.configuration, config); err != nil {
		// The anchor already advanced, so even a known configuration conflict
		// is incomplete publication, never a stale preparation with no writes.
		return pair.uncertain(ctx, pair.configuration, config, err)
	}
	observed, err := pair.capture(ctx)
	if err != nil {
		return errors.Join(ErrGenerationObservationFailed, err)
	}
	// Another publisher may have committed only its anchor so far. Our own two
	// writes succeeded; classify the changed base before evaluating its pair.
	if !equalGenerationRaw(observed.anchor, anchor) {
		return errors.Join(ErrGenerationObservationFailed, pair.anchor.classifyGenerationChange(anchor, observed.anchor))
	}
	if _, err := observed.current(); err != nil {
		return errors.Join(ErrGenerationObservationFailed, err)
	}
	if !equalGenerationRaw(observed.configuration, config) {
		return errors.Join(ErrGenerationObservationFailed, ErrGenerationIncomplete)
	}
	if window != nil {
		if err := pair.anchor.accept(ctx, anchor, *window); err != nil {
			return errors.Join(ErrGenerationObservationFailed, err)
		}
	}
	return nil
}

// uncertain retains the original error even when a bounded read establishes
// that the full target record committed. Cancellation is never cleared to
// obtain a readback; a later explicit inspection can determine durable state.
func (pair generationPair) uncertain(ctx context.Context, domain generationDomain, target generationRaw, original error) error {
	observed, _, err := domain.capture(ctx)
	if err != nil {
		return errors.Join(ErrGenerationIncomplete, original, err)
	}
	if equalGenerationRaw(observed, target) {
		return errors.Join(ErrGenerationIncomplete, original, errors.New("mtc trust: full domain write observed; inspect the pair before explicit completion"))
	}
	return errors.Join(ErrGenerationIncomplete, original)
}
