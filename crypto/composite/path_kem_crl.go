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
	return kemPublicationStatus(chain, roots, now, now, crl)
}

// VerifyKEMRevocationTarget authenticates a public revocation target, never
// a credential. An expired leaf is checked at its signed NotAfter. Every
// authority in that same verified path must also be valid now. The ACME
// service independently authorizes the account against the exact leaf.
func VerifyKEMRevocationTarget(chain, roots []*x509.Certificate, now time.Time) error {
	at, err := kemRevocationTargetTime(chain, now)
	if err != nil {
		return err
	}
	return verifyKEMPath(chain, roots, at, func(i int, _ []pathSignedCertificate, views []pathCertificate) error {
		return checkCurrentKEMIssuer(i, views, now)
	})
}

func kemRevocationTargetTime(chain []*x509.Certificate, now time.Time) (time.Time, error) {
	if now.IsZero() || len(chain) == 0 || len(chain) > MaxTransportCertificates || chain[0] == nil {
		return time.Time{}, ErrChain
	}
	leaf, _, err := ParseKEMSubjectCertificate(chain[0].Raw, kemLimits())
	if err != nil || now.Before(leaf.NotBefore) {
		return time.Time{}, ErrChain
	}
	if now.After(leaf.NotAfter) {
		return leaf.NotAfter, nil
	}
	return now, nil
}

func checkCurrentKEMIssuer(i int, views []pathCertificate, now time.Time) error {
	// verifyPathCore visits each signed child, including the leaf. Its parent
	// covers each CA on that exact path once, including the trust anchor.
	if i < 1 || i >= len(views) || !views[i-1].validAt(now) {
		return ErrChain
	}
	return nil
}

// KEMRevocationPublicationStatus checks the current direct CRL after a
// revocation request. Only the leaf may have expired. Absence from this
// CRL does not establish a usable certificate or a failed revocation.
func KEMRevocationPublicationStatus(chain, roots []*x509.Certificate, now time.Time, crl []byte) (RevocationStatus, error) {
	at, err := kemRevocationTargetTime(chain, now)
	if err != nil {
		return RevocationUnknown, err
	}
	return kemPublicationStatus(chain, roots, at, now, crl)
}

func kemPublicationStatus(chain, roots []*x509.Certificate, at, now time.Time, crl []byte) (RevocationStatus, error) {
	if len(crl) == 0 || len(crl) > MaxCompositeCRLDERBytes {
		return RevocationUnknown, ErrChain
	}
	limits := kemLimits()
	limits.MaxBytes = MaxCompositeCRLDERBytes
	options := ChainOptions{Time: now, DERLimits: limits, MaxCRLs: 1}
	var result RevocationStatus
	err := verifyKEMPath(chain, roots, at, func(i int, certs []pathSignedCertificate, views []pathCertificate) error {
		if err := checkCurrentKEMIssuer(i, views, now); err != nil {
			return err
		}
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
