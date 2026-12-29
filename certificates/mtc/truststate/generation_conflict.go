// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"errors"
)

// Classification performs one bounded observation only. It never retries the
// write, completes a torn pair, or promises the observed state remains current.
func (domain generationDomain) classifyConflict(ctx context.Context, expected generationRaw, cause error) error {
	observed, _, err := domain.capture(ctx)
	if err != nil {
		return errors.Join(ErrHeadConflict, cause, err)
	}
	return errors.Join(domain.classifyGenerationChange(expected, observed), cause)
}

func (domain generationDomain) classifyGenerationChange(expected, observed generationRaw) error {
	if !bytes.Equal(expected[generationIdentityField], observed[generationIdentityField]) ||
		!bytes.Equal(expected[generationPolicyField], observed[generationPolicyField]) ||
		!bytes.Equal(expected[generationRoleField], observed[generationRoleField]) ||
		!bytes.Equal(expected[generationFormatField], observed[generationFormatField]) {
		return ErrGenerationChanged
	}
	old, err := decodeGenerationSecurity(expected[generationSecurityField], domain.limits)
	if err != nil {
		return errors.Join(ErrHeadConflict, err)
	}
	next, err := decodeGenerationSecurity(observed[generationSecurityField], domain.limits)
	if err != nil {
		return errors.Join(ErrHeadConflict, err)
	}
	if old.Identity != next.Identity || old.Version != next.Version || old.Digest != next.Digest || old.Assurance != next.Assurance {
		return ErrGenerationChanged
	}
	if old.Revocation != next.Revocation || !equalGenerationRanges(old.Ranges, next.Ranges) || !equalGenerationCRL(old.CRL, next.CRL) {
		return ErrGenerationCRLChanged
	}
	// Optimistic write conflicts may leave even identical bytes. They remain
	// an explicit conservative refusal, not a claim of incomplete installation.
	return ErrHeadConflict
}
