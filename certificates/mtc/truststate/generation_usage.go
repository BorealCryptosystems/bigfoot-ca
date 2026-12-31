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
// Successful checks retain their supplied validation instant and require the
// captured security bindings at the final store observation; they do not
// close already established connections after a later policy transition.
type GenerationVerifier struct {
	store      *GenerationStore
	security   generationSecurity
	payload    []byte
	crl        []byte
	log        uint16
	expires    time.Time
	crlStarts  time.Time
	crlExpires time.Time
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
// on its own: acceptance must use this verifier or recheck Current afterwards.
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
// peer. Read-only verification uses that same instant throughout the operation;
// its final check rereads policy/status bindings, not a wall clock. Callers
// requiring acceptance at the current native clock use a live acquisition.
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
		crl: bytes.Clone(crlDER), log: logNumber, expires: time.Unix(document.ExpiresAt, 0),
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
	// Discard the expired prefix of the already validated retained set.
	// No later landmark is inferred from a checkpoint or certificate.
	for len(policy.Landmarks) != 0 && !now.Before(time.Unix(policy.Landmarks[0].ExpiresAt, 0)) {
		policy.Landmarks = policy.Landmarks[1:]
	}
	return policy, nil
}

// Current rejects policy/assurance/revocation changes and a newer CRL that was
// not used for this verdict. Independently verified monotonic head advances
// are allowed. The captured policy and fresh CRL must still be unexpired.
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
func (view *GenerationVerifier) Current(ctx context.Context, now time.Time) error {
	if err := view.validAt(now); err != nil {
		return err
	}
	_, current, _, err := view.store.currentDocument(ctx, now)
	if err != nil {
		return err
	}
	return view.checkSecurity(current.security)
}

func (view *GenerationVerifier) checkSecurity(next generationSecurity) error {
	for _, h := range next.Heads {
		if h.Log == view.log && h.Conflict.Size != 0 {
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

// VerifyStandalone accepts either a matching retained subtree or the full
// current cosigner quorum, while preserving X.509 and revocation checks.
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
	if err := view.Current(ctx, now); err != nil {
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
	if err := view.Current(ctx, now); err != nil {
		return nil, certificate.GenericLandmarkSelection{}, err
	}
	return result, landmark, nil
}

// RetainedLandmarks returns owned, unexpired metadata for announcements.
// Ephemeral acquisitions are not added to this set. Callers must recheck
// Current before using an announcement retained across other work.
func (view *GenerationVerifier) RetainedLandmarks(ctx context.Context, now time.Time) ([]certificate.GenericLandmark, error) {
	if err := view.Current(ctx, now); err != nil {
		return nil, err
	}
	policy, err := view.policyAt(now)
	if err != nil {
		return nil, err
	}
	if err := view.Current(ctx, now); err != nil {
		return nil, err
	}
	return policy.Landmarks, nil
}
