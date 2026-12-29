// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// VerifiedHistoricalACMECertificate reads a previously completed MTC
// certificate and its exact completed SQL persistence claim. It creates no
// new claim, signature or journal entry. Its result proves a historical
// issuance fact; it says nothing about the certificate's present TLS validity
// or revocation status. now is the caller's shared SQL clock for the
// not-before check; it is not presented as the time of the HSM operation.
// This recovery path is limited to the configured direct-key MTC profile.
func (issuer *Issuer) VerifiedHistoricalACMECertificate(ctx context.Context,
	requestID [32]byte, now time.Time,
) ([]byte, effect.Claim, bool, error) {
	if issuer == nil || issuer.effects == nil || ctx == nil ||
		ctx.Err() != nil || requestID == [32]byte{} ||
		now.IsZero() ||
		issuer.trust.Mode != certificate.TrustDirectKey {
		return nil, effect.Claim{}, false, ErrInvalid
	}
	index, tbs, err := issuer.journal.IssuancePayload(requestID)
	if err != nil {
		return nil, effect.Claim{}, false, err
	}
	if len(tbs) == 0 || len(tbs) > issuer.trust.Limits.MaxCertificateBytes {
		return nil, effect.Claim{}, false, ErrInvalid
	}
	stored, err := issuer.journal.Entry(index)
	if err != nil {
		return nil, effect.Claim{}, false, err
	}
	entry, err := certificate.EntryFromTBS(tbs, nil)
	if err != nil || !bytes.Equal(entry, stored) {
		return nil, effect.Claim{}, false, ledger.ErrCorrupt
	}
	serial := uint64(issuer.trust.LogNumber)<<48 | index
	der, claim, found, err := issuer.journal.ReadCompletedCertificateFenced(
		issuer.effects, requestID, serial,
		issuer.trust.Limits.MaxCertificateBytes)
	if err != nil || !found {
		return nil, effect.Claim{}, found, err
	}
	if err := issuer.validateHistoricalCompleted(ctx, der, tbs, index,
		now); err != nil {
		return nil, effect.Claim{}, false, err
	}
	return der, claim, true, nil
}

// validateHistoricalCompleted establishes the cryptographic and structural
// issuance fact without applying the certificate's current revocation or leaf
// expiration status. It does not attest when the HSM physically signed.
func (issuer *Issuer) validateHistoricalCompleted(ctx context.Context, der, tbs []byte,
	index uint64, now time.Time,
) error {
	if issuer == nil || now.IsZero() ||
		issuer.trust.Mode != certificate.TrustDirectKey {
		return ErrInvalid
	}
	trust, err := issuer.storedMirrorTrust(ctx, der, index)
	if err != nil {
		return err
	}
	trust.Now = now
	trust.Revocation = certificate.RevocationByPolicyNotRequired
	trust.RevokedRanges = nil
	trust.CRLDER = nil
	parsed, err := certificate.VerifyStandaloneForLifecycle(der, trust)
	if err != nil || parsed == nil ||
		!bytes.Equal(parsed.RawTBSCertificate, tbs) ||
		parsed.SerialNumber == nil ||
		parsed.SerialNumber.Uint64() !=
			uint64(trust.LogNumber)<<48|index {
		return ErrInvalid
	}
	return nil
}
