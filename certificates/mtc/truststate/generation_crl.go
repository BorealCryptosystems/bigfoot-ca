// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// RefreshGenerationCRL validates actual bounded DER against the current
// pinned CA, then advances both domains without changing policy or roots.
// It is an explicit acquisition operation, separate from verification. A
// divergent pair is refused and never completed here. Same number requires
// identical DER. A conflict is returned without retry or signature replay.
// version/digest bind the acquisition to the caller's selected generation.
func (store *GenerationStore) RefreshGenerationCRL(ctx context.Context, version uint64, digest [32]byte, der []byte, now time.Time) (certificate.CRLStatus, error) {
	if store == nil || store.access != generationUse && store.access != generationAdmin {
		return certificate.CRLStatus{}, ErrState
	}
	before, current, document, err := store.currentDocument(ctx, now)
	if err != nil {
		return certificate.CRLStatus{}, err
	}
	if version != current.security.Version || digest != current.security.Digest {
		return certificate.CRLStatus{}, ErrGenerationChanged
	}
	if document.Revocation != "crl" || !now.Before(time.Unix(document.ExpiresAt, 0)) {
		return certificate.CRLStatus{}, ErrState
	}
	if len(der) == 0 || len(der) > document.MaxCRLBytes {
		return certificate.CRLStatus{}, ErrLimit
	}
	policy, err := document.policyForLog(document.LogRange.First, now)
	if err != nil {
		return certificate.CRLStatus{}, err
	}
	policy.Certificate.CRLDER = bytes.Clone(der)
	status, err := certificate.InspectCurrentCRL(policy.Certificate)
	if err != nil {
		return certificate.CRLStatus{}, err
	}
	next := current.security
	next.CRL = &generationCRL{Number: status.Number, DERHash: status.DERHash}
	prepared := PreparedGeneration{pair: store.pair, before: before, security: next, payload: current.policy.Payload}
	if err := prepared.configureLimits(document); err != nil {
		return certificate.CRLStatus{}, err
	}
	if err := generationPreservesFloor(current.security, next, prepared.pair.configuration.limits); err != nil {
		return certificate.CRLStatus{}, err
	}
	if equalGenerationCRL(current.security.CRL, next.CRL) {
		// No-op acquisition still rechecks the captured pair and cancellation.
		observed, err := store.pair.capture(ctx)
		if err != nil {
			return certificate.CRLStatus{}, err
		}
		if !equalGenerationRaw(observed.anchor, before.anchor) || !equalGenerationRaw(observed.configuration, before.configuration) {
			return certificate.CRLStatus{}, ErrPreparationStale
		}
		return status, nil
	}
	if err := prepared.checkCapacity(); err != nil {
		return certificate.CRLStatus{}, err
	}
	if err := prepared.pair.publish(ctx, before, next, current.policy.Payload); err != nil {
		return certificate.CRLStatus{}, err
	}
	return status, nil
}
