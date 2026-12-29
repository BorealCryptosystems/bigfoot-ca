// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type historicalMirrorReader interface {
	HistoricalMirror(context.Context, []byte) (ledger.HistoricalMirror, bool, error)
}

// A retired key is selected only for the exact completed bytes held by this
// journal. Fresh issuance continues to use validateCompleted with current
// trust. Neither path changes the relying party's separately configured policy.
func (issuer *Issuer) storedMirrorTrust(ctx context.Context, der []byte, index uint64) (certificate.Trust, error) {
	if issuer == nil || ctx == nil {
		return certificate.Trust{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return certificate.Trust{}, err
	}
	trust := issuer.trust
	if len(der) == 0 || len(der) > trust.Limits.MaxCertificateBytes || index >= merkle.MaxTreeSize {
		return certificate.Trust{}, ErrInvalid
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || !certificate.HasMTCProofAlgorithm(der) || leaf.SerialNumber == nil ||
		!leaf.SerialNumber.IsUint64() || leaf.SerialNumber.Uint64() != uint64(trust.LogNumber)<<48|index {
		return certificate.Trust{}, ErrInvalid
	}
	proof, err := merkle.ParseProof(leaf.Signature, trust.Limits.MaxProofBytes, trust.Limits.MaxCosignatures)
	if err != nil {
		return certificate.Trust{}, ErrInvalid
	}
	// Current-key validation retains its existing behavior. Unknown signatures
	// cannot acquire a historical identity without an exact durable completion.
	for _, signature := range proof.Signatures {
		if bytes.Equal(signature.ID, trust.MirrorID) {
			return trust, nil
		}
	}
	reader, ok := issuer.journal.(historicalMirrorReader)
	if !ok || len(proof.Signatures) != 2 {
		return certificate.Trust{}, ErrInvalid
	}
	matched, err := issuer.journal.MatchesCompletedCertificate(leaf.SerialNumber.Uint64(), der)
	if err != nil {
		return certificate.Trust{}, err
	}
	if !matched {
		return certificate.Trust{}, ErrInvalid
	}
	var mirrorID []byte
	hasCA := false
	for _, signature := range proof.Signatures {
		if bytes.Equal(signature.ID, trust.CAID) {
			hasCA = true
		} else {
			mirrorID = signature.ID
		}
	}
	if !hasCA || len(mirrorID) == 0 {
		return certificate.Trust{}, ErrInvalid
	}
	old, found, err := reader.HistoricalMirror(ctx, mirrorID)
	if err != nil {
		return certificate.Trust{}, err
	}
	if !found || !bytes.Equal(old.ID, mirrorID) || index >= old.Through || proof.Subtree.End > old.Through {
		return certificate.Trust{}, ErrInvalid
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), old.Public)
	if err != nil {
		return certificate.Trust{}, ErrInvalid
	}
	trust.MirrorID = bytes.Clone(old.ID)
	trust.MirrorPublic = public
	return trust, nil
}

// Current expiry, revocation, names and usage still apply to normal delivery.
// Only issuance-fact readers explicitly use their historical status contract.
func (issuer *Issuer) validateStoredCompleted(ctx context.Context, der, tbs []byte, index uint64,
	now time.Time,
) ([]byte, error) {
	trust, err := issuer.storedMirrorTrust(ctx, der, index)
	if err != nil {
		return nil, err
	}
	reader := *issuer
	reader.trust = trust
	return reader.validateCompleted(der, tbs, index, now)
}
