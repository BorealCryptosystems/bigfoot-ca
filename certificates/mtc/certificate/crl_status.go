// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/sha256"
	"time"
)

// CRLStatus identifies the exact current, signed CRL checked against a trust
// policy. It is inspection data, not an authorization to install a status or
// accept a certificate. Stateful consumers must validate the actual DER.
type CRLStatus struct {
	Number     uint64
	DERHash    [32]byte
	ThisUpdate time.Time
	NextUpdate time.Time
}

// InspectCurrentCRL checks a bounded full CRL's signature, issuer, validity,
// extensions and entry count. It performs no I/O. The number must fit a signed
// 64-bit counter. With a configured CA certificate, the CRL must also match
// its subject/key identifier and expire no later than that CA. This does not
// replace PKIX path validation or test a leaf's revocation status.
func InspectCurrentCRL(trust Trust) (CRLStatus, error) {
	if trust.Revocation != RevocationCRLRequired || trust.validateInputs(false) != nil {
		return CRLStatus{}, ErrCertificate
	}
	issuer, err := IssuerName(trust.CAID)
	if err != nil {
		return CRLStatus{}, err
	}
	list := validDirectCRLPolicy(issuer, trust)
	if list == nil || list.Number == nil || list.Number.Sign() < 0 || list.Number.BitLen() > 63 {
		return CRLStatus{}, ErrCertificate
	}
	if len(trust.CACertificateDER) != 0 {
		ca, err := ValidateRevocationIssuer(trust.CACertificateDER, trust.CAID, trust.CAPublic)
		if err != nil || trust.Now.Before(ca.NotBefore) || !trust.Now.Before(ca.NotAfter) ||
			!bytes.Equal(list.RawIssuer, ca.RawSubject) || len(list.AuthorityKeyId) == 0 ||
			!bytes.Equal(list.AuthorityKeyId, ca.SubjectKeyId) || list.NextUpdate.After(ca.NotAfter) {
			return CRLStatus{}, ErrCertificate
		}
	}
	return CRLStatus{
		Number: list.Number.Uint64(), DERHash: sha256.Sum256(trust.CRLDER),
		ThisUpdate: list.ThisUpdate.UTC(), NextUpdate: list.NextUpdate.UTC(),
	}, nil
}
