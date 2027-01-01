// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

var (
	ErrGenerationChanged    = errors.New("GENERATION_CHANGED: mtc trust generation changed; obtain a current verifier")
	ErrGenerationCRLChanged = errors.New("REVOCATION_CHANGED: mtc trust CRL or revoked ranges changed; obtain current status")
)

// GenerationVerifier owns one policy and CRL snapshot, bound to its live
// store. Its zero value is unusable. Every operation checks that binding before
// and after verification. Read-only verification never repairs or advances the reference.
// Continuity decisions also check the local clock at the final store
// observation. A later policy transition does not close existing connections.
type GenerationVerifier struct {
	store      *GenerationStore
	security   generationSecurity
	payload    []byte
	crl        []byte
	log        uint16
	expires    time.Time
	crlStarts  time.Time
	crlExpires time.Time
	continuity bool
}

// Snapshot returns owned metadata of the exact captured generation for
// transport selection. Callers must not retain it as a substitute for the
// live verifier, or use a field from another generation in the same operation.
func (view *GenerationVerifier) Snapshot(ctx context.Context, now time.Time) (GenerationSnapshot, error) {
	if err := view.Current(ctx, now); err != nil {
		return GenerationSnapshot{}, err
	}
	document, err := DecodeTrustGenerationV1(view.payload, now, view.store.pair.configuration.maxPolicy)
	if err != nil {
		return GenerationSnapshot{}, err
	}
	if err := view.Current(ctx, now); err != nil {
		return GenerationSnapshot{}, err
	}
	return GenerationSnapshot{Version: view.security.Version, Digest: view.security.Digest, Document: document}, nil
}

// CurrentPolicy supplies owned parameters for bounded parsing and integration
// with stateless SDK consumers. The returned value has no continuing binding
// on its own. A covered certificate decision must use this verifier or
// a live subtree. Rechecking Current alone does not bind a certificate.
func (view *GenerationVerifier) CurrentPolicy(ctx context.Context, now time.Time) (certificate.GenericTrust, error) {
	if err := view.Current(ctx, now); err != nil {
		return certificate.GenericTrust{}, err
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return policy, err
	}
	if err := view.Current(ctx, now); err != nil {
		return certificate.GenericTrust{}, err
	}
	if view.continuity {
		trimExpiredLandmarks(&policy, time.Now())
	}
	return policy, nil
}

func (store *GenerationStore) currentDocument(ctx context.Context, now time.Time) (capturedGenerationPair, generationCurrent, TrustGenerationV1, error) {
	if store == nil || ctx == nil || now.IsZero() || store.access == 0 {
		return capturedGenerationPair{}, generationCurrent{}, TrustGenerationV1{}, ErrState
	}
	before, err := store.pair.capture(ctx)
	if err != nil {
		return before, generationCurrent{}, TrustGenerationV1{}, err
	}
	current, err := before.current()
	// A publisher commits the anchor before the configuration for policy,
	// head and CRL changes alike. Retry only a validated, incomplete pair;
	// capture errors (including the NoSQL driver's operation timeout) are
	// terminal. All observations and waits share the caller's deadline.
	for attempt := 0; attempt < 8 && errors.Is(err, ErrGenerationIncomplete); attempt++ {
		select {
		case <-ctx.Done():
			return before, current, TrustGenerationV1{}, ctx.Err()
		case <-time.After((1 << attempt) * time.Millisecond):
		}
		before, err = store.pair.capture(ctx)
		if err != nil {
			return before, current, TrustGenerationV1{}, err
		}
		current, err = before.current()
	}
	if ctx.Err() != nil {
		return before, current, TrustGenerationV1{}, ctx.Err()
	}
	if err != nil {
		return before, current, TrustGenerationV1{}, err
	}
	document, err := DecodeTrustGenerationV1(current.policy.Payload, now, store.pair.configuration.maxPolicy)
	if err == nil {
		err = document.matchesSecurity(current.security)
	}
	return before, current, document, err
}

// OpenVerifier validates a coherent, current generation and a separately
// acquired CRL. In CRL mode the exact number/hash must already be anchored by
// RefreshGenerationCRL; inspection never advances or completes that record.
// now is the caller's trusted validation instant, never a field supplied by a
// peer. Without continuity this may be an explicit historical instant.
// For a covered operation it is only the starting time. Read-only acceptance
// also checks the local time after observing the current policy and status.
// No network access, repair, or write is needed for this final check.
func (store *GenerationStore) OpenVerifier(ctx context.Context, logNumber uint16, crlDER []byte, now time.Time) (*GenerationVerifier, error) {
	_, current, document, err := store.currentDocument(ctx, now)
	if err != nil {
		return nil, err
	}
	view, err := store.boundVerifier(current, document, logNumber, crlDER, now)
	if err != nil {
		return nil, err
	}
	if err := view.Current(ctx, now); err != nil {
		return nil, err
	}
	return view, nil
}

// boundVerifier validates the captured credentials without granting a usable
// handle. Only OpenVerifier may release one, after the live conflict check.
func (store *GenerationStore) boundVerifier(current generationCurrent, document TrustGenerationV1, logNumber uint16, crlDER []byte, now time.Time) (*GenerationVerifier, error) {
	if len(crlDER) > document.MaxCRLBytes {
		return nil, ErrLimit
	}
	view := &GenerationVerifier{
		store: store, security: current.security, payload: current.policy.Payload,
		continuity: document.Continuity != nil,
		crl:        bytes.Clone(crlDER), log: logNumber, expires: time.Unix(document.ExpiresAt, 0),
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, err
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if policy.Certificate.Revocation == certificate.RevocationCRLRequired {
		status, err := certificate.InspectCurrentCRL(policy.Certificate)
		if err != nil {
			return nil, err
		}
		if view.security.CRL == nil || view.security.CRL.Number != status.Number || view.security.CRL.DERHash != status.DERHash {
			return nil, ErrGenerationCRLChanged
		}
		view.crlStarts, view.crlExpires = status.ThisUpdate, status.NextUpdate
	}
	return view, nil
}

func (view *GenerationVerifier) policyAt(now time.Time) (certificate.GenericTrust, error) {
	if view == nil || view.store == nil || now.IsZero() {
		return certificate.GenericTrust{}, ErrState
	}
	document, err := DecodeTrustGenerationV1(view.payload, now, view.store.pair.configuration.maxPolicy)
	if err != nil {
		return certificate.GenericTrust{}, err
	}
	policy, err := document.policyForLog(view.log, now)
	if err != nil {
		return policy, err
	}
	policy.Certificate.CRLDER = bytes.Clone(view.crl)
	policy.RequireTrustedSubtree = document.Continuity != nil
	trimExpiredLandmarks(&policy, now)
	return policy, nil
}

// Expiry is monotonic in a validated list. Dropping the expired prefix
// neither changes durable trust nor infers any new landmark.
func trimExpiredLandmarks(policy *certificate.GenericTrust, now time.Time) {
	for len(policy.Landmarks) != 0 && !now.Before(time.Unix(policy.Landmarks[0].ExpiresAt, 0)) {
		policy.Landmarks = policy.Landmarks[1:]
	}
}

func (view *GenerationVerifier) validAt(now time.Time) error {
	if view == nil || view.store == nil {
		return ErrState
	}
	if now.IsZero() || !now.Before(view.expires) ||
		view.security.Revocation == generationRevocationCRL && (now.Before(view.crlStarts) || !now.Before(view.crlExpires)) {
		return ErrState
	}
	return nil
}

// Current rejects changes to policy, assurance, revocation or conflict
// state. A monotonic extension of the same history remains admissible.
func (view *GenerationVerifier) Current(ctx context.Context, now time.Time) error {
	if err := view.validAt(now); err != nil {
		return err
	}
	_, current, _, err := view.store.currentDocument(ctx, now)
	if err != nil {
		return err
	}
	if err := view.checkSecurity(current.security); err != nil {
		return err
	}
	if view.continuity && view.validAt(time.Now()) != nil {
		return ErrValidationExpired
	}
	return ctx.Err()
}

func (view *GenerationVerifier) checkSecurity(next generationSecurity) error {
	for _, h := range next.Heads {
		if h.Log == view.log && h.frozen() {
			return ErrDivergence
		}
	}
	return view.checkBindings(next)
}
func (view *GenerationVerifier) checkBindings(next generationSecurity) error {
	old := view.security
	if old.Identity != next.Identity || old.Version != next.Version || old.Digest != next.Digest ||
		old.Assurance != next.Assurance || old.Revocation != next.Revocation || !equalGenerationRanges(old.Ranges, next.Ranges) {
		return ErrGenerationChanged
	}
	if old.Revocation == generationRevocationCRL && !equalGenerationCRL(old.CRL, next.CRL) {
		return ErrGenerationCRLChanged
	}
	if err := generationPreservesFloor(old, next, generationRecordLimits{MaxHeads: max(1, len(next.Heads)), MaxRanges: len(next.Ranges)}); err != nil {
		return err
	}
	return nil
}

// VerifyStandalone requires an exact active subtree match under continuity.
// Without that profile a current cosigner quorum can also establish trust.
// Neither mode fetches missing evidence or changes the durable reference.
func (view *GenerationVerifier) VerifyStandalone(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	return view.verifyStandalone(ctx, der, now, false)
}

// VerifyStandaloneForLifecycle defers only leaf expiry for renewal/rekey.
// Generation, landmark, CRL, purpose and all other checks remain applicable.
func (view *GenerationVerifier) VerifyStandaloneForLifecycle(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	return view.verifyStandalone(ctx, der, now, true)
}

func (view *GenerationVerifier) verifyStandalone(ctx context.Context, der []byte, now time.Time, allowExpired bool) (*x509.Certificate, error) {
	if err := view.Current(ctx, now); err != nil {
		return nil, err
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, err
	}
	var result *x509.Certificate
	if allowExpired {
		result, err = certificate.VerifyStandaloneForLifecycleWithPolicy(der, policy)
	} else {
		result, err = certificate.VerifyStandaloneWithPolicy(der, policy)
	}
	if err != nil {
		return nil, err
	}
	if err := view.finishCertificate(ctx, policy, result, allowExpired); err != nil {
		return nil, err
	}
	return result, nil
}

// VerifyLandmarkRelative requires an unexpired retained landmark and its
// exact root. It never fetches missing material or falls back to another mode.
func (view *GenerationVerifier) VerifyLandmarkRelative(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, certificate.GenericLandmarkSelection, error) {
	if err := view.Current(ctx, now); err != nil {
		return nil, certificate.GenericLandmarkSelection{}, err
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, certificate.GenericLandmarkSelection{}, err
	}
	result, landmark, err := certificate.VerifyLandmarkRelativeWithPolicy(der, policy)
	if err != nil {
		return nil, certificate.GenericLandmarkSelection{}, err
	}
	if err := view.finishCertificate(ctx, policy, result, false); err != nil {
		return nil, certificate.GenericLandmarkSelection{}, err
	}
	return result, landmark, nil
}

// All source evidence has already been verified. Collect the time bounds
// before the final reread so a wait for storage cannot extend their validity.
func (view *GenerationVerifier) finishCertificate(ctx context.Context, policy certificate.GenericTrust, leaf *x509.Certificate, allowExpired bool) error {
	now := policy.Certificate.Now
	if !view.continuity {
		return view.Current(ctx, now)
	}
	selected, err := policy.SelectLandmark(leaf.SerialNumber.Uint64() & ((1 << 48) - 1))
	if err != nil {
		return err
	}
	start, end, err := certificate.VerificationTimeWindow(leaf, policy.Certificate, allowExpired)
	if err != nil {
		return err
	}
	if err := view.Current(ctx, now); err != nil {
		return err
	}
	final := time.Now()
	if final.Before(start) || !end.IsZero() && !final.Before(end) || !final.Before(selected.ExpiresAt) || view.validAt(final) != nil {
		return ErrValidationExpired
	}
	return nil
}

// RetainedLandmarks returns owned, unexpired metadata for announcements.
// Ephemeral acquisitions are not added to this set. Callers must recheck
// Current before using an announcement retained across other work.
func (view *GenerationVerifier) RetainedLandmarks(ctx context.Context, now time.Time) ([]certificate.GenericLandmark, error) {
	policy, err := view.CurrentPolicy(ctx, now)
	if err != nil {
		return nil, err
	}
	return policy.Landmarks, nil
}
