// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"time"
)

// RevocationStatus describes exactly one verified, current, complete direct
// CRL. It makes no assertion about a later CRL or a pending server update.
type RevocationStatus uint8

const (
	RevocationUnknown RevocationStatus = iota
	RevocationGood
	RevocationRevoked
)

// KEMLeafRevocationStatus verifies an ordered leaf-first path and one complete
// DER CRL from the leaf's issuer. Intermediate revocation is outside this
// check. An invalid path or missing, stale or invalid CRL always returns
// RevocationUnknown and an error, even when its bytes contain the serial.
func KEMLeafRevocationStatus(chain, roots []*x509.Certificate, now time.Time, crl []byte) (RevocationStatus, error) {
	if len(crl) == 0 || len(crl) > MaxCompositeCRLDERBytes {
		return RevocationUnknown, ErrChain
	}
	limits := kemLimits()
	limits.MaxBytes = MaxCompositeCRLDERBytes
	options := ChainOptions{Time: now, DERLimits: limits, MaxCRLs: 1}
	var result RevocationStatus
	err := verifyKEMPath(chain, roots, now, func(i int, certs []pathSignedCertificate, views []pathCertificate) error {
		if i != len(views)-1 {
			return nil
		}
		if i < 1 || !views[i].directCRLCompatible {
			return ErrChain
		}
		issuer := certs[i-1]
		status, err := directCRLStatusForMode(crl, views[i], views[i-1], issuer, options, issuer.subjectProfile() == 0)
		if err != nil {
			return err
		}
		result = status
		return nil
	})
	if err != nil || result == RevocationUnknown {
		return RevocationUnknown, ErrChain
	}
	return result, nil
}

// VerifyKEMChainWithLeafCRL accepts only a verified current direct CRL
// in which the KEM leaf is absent. It verifies the same path as VerifyKEMChain.
func VerifyKEMChainWithLeafCRL(chain, roots []*x509.Certificate, now time.Time, crl []byte) error {
	status, err := KEMLeafRevocationStatus(chain, roots, now, crl)
	if err != nil || status != RevocationGood {
		return ErrChain
	}
	return nil
}
