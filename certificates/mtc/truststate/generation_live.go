// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// ErrUnattestedLandmark prevents distribution observations from becoming an
// implicit trusted landmark announcement. Use the transport observation for UI.
var ErrUnattestedLandmark = errors.New("mtc trust: landmark metadata is a distribution observation")

// ErrHeadConflict reports a changed captured head state or a native optimistic
// transaction conflict, including independent log advances or identical writes.
// A bounded storage retry may revalidate the proof against a fresh capture.
var ErrHeadConflict = errors.New("HEAD_CONFLICT")

// GenerationLiveSubtree is an ephemeral validated landmark. Its roots never
// become part of the retained policy or durable announcements. It expires
// with the checkpoint freshness, landmark, policy and CRL used to acquire it.
// Its zero value is unusable and its data cannot be replaced by the caller.
type GenerationLiveSubtree struct {
	verifier         *GenerationVerifier
	landmark         certificate.GenericLandmark
	expires          time.Time
	starts           time.Time
	observedMetadata bool
	advanced         bool
	olderBound       *GenerationHead
}

// Current checks the live proof's deadlines and its generation/CRL binding.
// It performs no I/O other than bounded reads of the two nosql domains.
func (live *GenerationLiveSubtree) Current(ctx context.Context, now time.Time) error {
	return live.applicationError(live.current(ctx, now))
}

func (live *GenerationLiveSubtree) current(ctx context.Context, now time.Time) error {
	if live == nil || live.verifier == nil || now.IsZero() {
		return ErrState
	}
	if now.Before(live.starts) || !now.Before(live.expires) || !now.Before(time.Unix(live.landmark.ExpiresAt, 0)) {
		return ErrValidationExpired
	}
	if err := live.verifier.Current(ctx, now); err != nil {
		return err
	}
	if live.verifier.continuity {
		final := time.Now()
		if final.Before(live.starts) || !final.Before(live.expires) || !final.Before(time.Unix(live.landmark.ExpiresAt, 0)) {
			return ErrValidationExpired
		}
	}
	return nil
}

// Landmark returns the selected number and effective expiry for this live
// use, not a declaration that the landmark is retained in durable trust.
func (live *GenerationLiveSubtree) Landmark(ctx context.Context, now time.Time) (uint64, time.Time, error) {
	if live != nil && live.observedMetadata {
		return 0, time.Time{}, live.applicationError(ErrUnattestedLandmark)
	}
	if err := live.Current(ctx, now); err != nil {
		return 0, time.Time{}, err
	}
	expires := time.Unix(live.landmark.ExpiresAt, 0)
	for _, bound := range []time.Time{live.expires, live.verifier.expires, live.verifier.crlExpires} {
		if !bound.IsZero() && bound.Before(expires) {
			expires = bound
		}
	}
	return live.landmark.Number, expires.UTC(), nil
}

func (live *GenerationLiveSubtree) policy(ctx context.Context, now time.Time) (certificate.GenericTrust, error) {
	if err := live.Current(ctx, now); err != nil {
		return certificate.GenericTrust{}, err
	}
	policy, err := live.verifier.policyAt(now)
	if err != nil {
		return policy, err
	}
	policy.Landmarks = []certificate.GenericLandmark{live.landmark}
	return policy, nil
}

// VerifyStandalone checks the complete certificate under the captured policy,
// requiring the exact acquired interval and root under continuity. Status is rechecked
// before returning, with no acquisition or replay on an error. The supplied
// now is a preliminary validation instant. Final live acceptance additionally
// samples the current local/native store clocks, so a historical now cannot
// authorize an expired live result.
func (live *GenerationLiveSubtree) VerifyStandalone(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	return live.applicationResult(live.verifyStandalone(ctx, der, now))
}
func (live *GenerationLiveSubtree) verifyStandalone(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	policy, err := live.policy(ctx, now)
	if err != nil {
		return nil, err
	}
	result, err := certificate.VerifyStandaloneWithPolicy(der, policy)
	if err != nil {
		return nil, err
	}
	if err := live.accept(ctx, result, false); err != nil {
		return nil, err
	}
	return result, nil
}

// VerifyRelative requires a certificate matching the acquired landmark and
// applies the same X.509, purpose and revocation checks as standalone use.
func (live *GenerationLiveSubtree) VerifyRelative(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	return live.applicationResult(live.verifyRelative(ctx, der, now, false))
}
func (live *GenerationLiveSubtree) applicationResult(leaf *x509.Certificate, err error) (*x509.Certificate, error) {
	if err != nil {
		return nil, live.applicationError(err)
	}
	return leaf, nil
}

// Failures after this handle advanced the head cannot undo its acquisition.
// A different reader's advance never sets this marker.
func (live *GenerationLiveSubtree) applicationError(err error) error {
	if err != nil && live != nil && live.advanced && !errors.Is(err, ErrHeadAdvanced) {
		return errors.Join(ErrHeadAdvanced, err)
	}
	return err
}

// VerifyRelativeForLifecycle defers only leaf expiry to the provisioner.
// It does not authorize renewal/rekey or prove possession of a leaf key.
func (live *GenerationLiveSubtree) VerifyRelativeForLifecycle(ctx context.Context, der []byte, now time.Time) (*x509.Certificate, error) {
	return live.applicationResult(live.verifyRelative(ctx, der, now, true))
}

func (live *GenerationLiveSubtree) verifyRelative(ctx context.Context, der []byte, now time.Time, allowExpired bool) (*x509.Certificate, error) {
	policy, err := live.policy(ctx, now)
	if err != nil {
		return nil, err
	}
	var result *x509.Certificate
	if allowExpired {
		result, _, err = certificate.VerifyLandmarkRelativeForLifecycleWithPolicy(der, policy)
	} else {
		result, _, err = certificate.VerifyLandmarkRelativeWithPolicy(der, policy)
	}
	if err != nil {
		return nil, err
	}
	if err := live.accept(ctx, result, allowExpired); err != nil {
		return nil, err
	}
	return result, nil
}
