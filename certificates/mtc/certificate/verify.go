// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// SerialRange is a half-open revocation interval. End may be 2^64.
type SerialRange struct {
	Start *big.Int
	End   *big.Int
}

type RevocationMode uint8

const (
	RevocationUnspecified RevocationMode = iota
	RevocationByPolicyNotRequired
	RevocationCRLRequired
)

// TrustMode selects either a directly pinned CA key or a validated CA path.
// It is never inferred from missing chain material.
type TrustMode uint8

const (
	TrustModeUnspecified TrustMode = iota
	TrustDirectKey
	TrustPKIX
)

// Trust contains only independently configured validation inputs. It never
// points to the issuer or log. Its CA and mirror keys must be distinct.
type Trust struct {
	Mode                 TrustMode
	CAID                 []byte
	MirrorID             []byte
	LogNumber            uint16
	CAPublic             *mldsa.PublicKey
	MirrorPublic         *mldsa.PublicKey
	Now                  time.Time
	Purpose              x509.ExtKeyUsage
	DNSName              string
	RevokedRanges        []SerialRange
	MaxRevokedRanges     int
	Revocation           RevocationMode
	CRLDER               []byte
	MaxCRLBytes          int
	MaxCRLEntries        int
	CACertificateDER     []byte
	IntermediateDER      [][]byte
	Roots                *x509.CertPool
	MaxChainCertificates int
	MaxChainBytes        int
	MaxNameWork          int
	MaxPolicyWork        int
	Limits               Limits
}

// Validate checks a relying party's complete, independently supplied trust
// configuration before it is used to accept an MTC certificate.
func (trust Trust) Validate() error { return trust.validate() }

func (trust Trust) validate() error {
	if !standaloneAvailable {
		return ErrToolchainUnavailable
	}
	if _, _, err := CosignerIdentities(trust.CAPublic, trust.MirrorPublic); err != nil {
		return err
	}
	if _, err := Name(trust.MirrorID); err != nil ||
		bytes.Equal(trust.CAID, trust.MirrorID) {
		return ErrCertificate
	}
	return trust.validateBase()
}

// validateBase checks the certificate and revocation inputs independently of
// any particular cosigner topology. The public Trust API remains the strict
// Bigfoot CA-and-mirror profile through validate above.
func (trust Trust) validateBase() error {
	return trust.validateInputs(true)
}

// validateInputs separates policy structure from the presence of an actual
// CRL. Certificate verification always calls it with requireCRL=true.
func (trust Trust) validateInputs(requireCRL bool) error {
	if !standaloneAvailable {
		return ErrToolchainUnavailable
	}
	if !trust.Limits.valid() || trust.LogNumber == 0 ||
		(trust.Mode != TrustDirectKey && trust.Mode != TrustPKIX) ||
		trust.CAPublic == nil || *trust.CAPublic == (mldsa.PublicKey{}) ||
		trust.CAPublic.Parameters().String() != "ML-DSA-44" ||
		trust.Now.IsZero() || trust.Revocation == RevocationUnspecified ||
		trust.Revocation > RevocationCRLRequired {
		return ErrCertificate
	}
	if _, err := Name(trust.CAID); err != nil {
		return err
	}
	if requireCRL && trust.Revocation == RevocationCRLRequired && len(trust.CRLDER) == 0 ||
		trust.Revocation == RevocationByPolicyNotRequired && len(trust.CRLDER) != 0 {
		return ErrCertificate
	}
	if trust.Revocation == RevocationCRLRequired &&
		(trust.MaxCRLBytes <= 0 || trust.MaxCRLEntries <= 0 ||
			len(trust.CRLDER) > trust.MaxCRLBytes) {
		return ErrLimit
	}
	if trust.Mode == TrustPKIX && len(trust.CACertificateDER) == 0 {
		return ErrCertificate
	}
	if trust.Mode == TrustDirectKey &&
		(len(trust.CACertificateDER) != 0 ||
			len(trust.IntermediateDER) != 0 || trust.Roots != nil) {
		return ErrCertificate
	}
	if len(trust.CACertificateDER) != 0 &&
		(trust.Roots == nil || trust.MaxChainCertificates < 2 ||
			trust.MaxChainBytes <= 0 || trust.MaxNameWork <= 0 ||
			trust.MaxPolicyWork <= 0 ||
			len(trust.IntermediateDER)+2 > trust.MaxChainCertificates ||
			len(trust.CACertificateDER) > trust.MaxChainBytes) {
		return ErrLimit
	}
	if len(trust.RevokedRanges) > 0 &&
		(trust.MaxRevokedRanges <= 0 ||
			len(trust.RevokedRanges) > trust.MaxRevokedRanges) {
		return ErrLimit
	}
	for _, intermediate := range trust.IntermediateDER {
		if len(intermediate) == 0 || len(intermediate) > trust.MaxChainBytes {
			return ErrLimit
		}
	}
	ceiling := new(big.Int).Lsh(big.NewInt(1), 64)
	for _, interval := range trust.RevokedRanges {
		if interval.Start == nil || interval.End == nil ||
			interval.Start.Sign() < 0 || interval.End.Cmp(interval.Start) <= 0 ||
			interval.End.Cmp(ceiling) > 0 {
			return ErrCertificate
		}
	}
	return nil
}

// VerifyStandalone checks the MTC proof independently of the issuer. It does
// not fetch CRLs, OCSP, anchors, logs, or trust configuration over a network.
// A successful proof is only one input to application authorization.
func VerifyStandalone(der []byte, trust Trust) (*x509.Certificate, error) {
	return verifyStandalone(der, trust, false)
}

// VerifyStandaloneForLifecycle validates an old MTC certificate before the
// provisioner decides whether renewal after expiry is allowed. It does not
// authorize the operation or prove possession of the old certificate's key.
func VerifyStandaloneForLifecycle(der []byte, trust Trust) (*x509.Certificate, error) {
	return verifyStandalone(der, trust, true)
}

func verifyStandalone(der []byte, trust Trust,
	allowExpiredLeaf bool,
) (*x509.Certificate, error) {
	if err := trust.validate(); err != nil {
		return nil, err
	}
	parsed, err := parse(der, trust.Limits)
	if err != nil || parsed.LogNumber != trust.LogNumber {
		return nil, ErrCertificate
	}
	if err := verifyCertificateBasics(parsed, trust, allowExpiredLeaf); err != nil {
		return nil, err
	}
	origin, err := LogOrigin(trust.CAID, parsed.LogNumber)
	if err != nil {
		return nil, ErrCertificate
	}
	subtree, err := merkle.EvaluateInclusion(parsed.Proof.Subtree.Start,
		parsed.Proof.Subtree.End, parsed.Index,
		merkle.LeafHash(parsed.Entry), parsed.Proof.Inclusion)
	if err != nil {
		return nil, ErrCertificate
	}
	caName, _ := Name(trust.CAID)
	mirrorName, _ := Name(trust.MirrorID)
	caVerified := false
	mirrorVerified := false
	for _, item := range parsed.Proof.Signatures {
		var public *mldsa.PublicKey
		var name string
		switch {
		case bytes.Equal(item.ID, trust.CAID):
			public, name = trust.CAPublic, caName
		case bytes.Equal(item.ID, trust.MirrorID):
			public, name = trust.MirrorPublic, mirrorName
		default:
			continue
		}
		statement := cosign.Signature{
			Name: name, Timestamp: 0, Bytes: item.Signature,
		}
		if cosign.Verify(public, statement, origin,
			parsed.Proof.Subtree.Start, parsed.Proof.Subtree.End,
			subtree) != nil {
			return nil, ErrCertificate
		}
		if bytes.Equal(item.ID, trust.CAID) {
			caVerified = true
		} else {
			mirrorVerified = true
		}
	}
	if !caVerified || !mirrorVerified {
		return nil, ErrCertificate
	}
	return parsed.Certificate, nil
}

func verifyCertificateBasics(parsed parsed, trust Trust,
	allowExpiredLeaf bool,
) error {
	issuer, err := IssuerName(trust.CAID)
	if err != nil || !bytes.Equal(parsed.Certificate.RawIssuer, issuer) ||
		parsed.Certificate.NotBefore.After(trust.Now) ||
		!parsed.Certificate.NotAfter.After(parsed.Certificate.NotBefore) ||
		(!allowExpiredLeaf && parsed.Certificate.NotAfter.Before(trust.Now)) ||
		len(parsed.Certificate.UnhandledCriticalExtensions) != 0 ||
		parsed.Certificate.IsCA {
		return ErrCertificate
	}
	if trust.DNSName != "" && parsed.Certificate.VerifyHostname(trust.DNSName) != nil {
		return ErrCertificate
	}
	if trust.Purpose != x509.ExtKeyUsageAny &&
		!permitsUsage(parsed.Certificate.ExtKeyUsage, trust.Purpose) {
		return ErrCertificate
	}
	for _, interval := range trust.RevokedRanges {
		if parsed.Certificate.SerialNumber.Cmp(interval.Start) >= 0 &&
			parsed.Certificate.SerialNumber.Cmp(interval.End) < 0 {
			return ErrCertificate
		}
	}
	if trust.Revocation == RevocationCRLRequired &&
		!validDirectCRL(parsed.Certificate, issuer, trust) {
		return ErrCertificate
	}
	if trust.Mode == TrustPKIX &&
		!validCAChain(parsed.Certificate, trust, allowExpiredLeaf) {
		return ErrCertificate
	}
	return nil
}

func permitsUsage(usages []x509.ExtKeyUsage, purpose x509.ExtKeyUsage) bool {
	if len(usages) == 0 {
		return true
	}
	for _, usage := range usages {
		if usage == purpose || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func validDirectCRL(leaf *x509.Certificate, issuer []byte, trust Trust) bool {
	list := validDirectCRLPolicy(issuer, trust)
	if list == nil {
		return false
	}
	for _, revoked := range list.RevokedCertificateEntries {
		if revoked.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return false
		}
	}
	return true
}

func validDirectCRLPolicy(issuer []byte, trust Trust) *x509.RevocationList {
	if len(trust.CRLDER) > trust.MaxCRLBytes {
		return nil
	}
	if composite.ValidateDER(trust.CRLDER, composite.DERLimits{
		MaxBytes:    trust.MaxCRLBytes,
		MaxDepth:    trust.Limits.MaxASN1Depth,
		MaxElements: trust.Limits.MaxASN1Elements,
	}) != nil {
		return nil
	}
	list, err := x509.ParseRevocationList(trust.CRLDER)
	if err != nil || !bytes.Equal(list.RawIssuer, issuer) ||
		list.ThisUpdate.After(trust.Now) || !list.NextUpdate.After(trust.Now) ||
		len(list.RevokedCertificateEntries) > trust.MaxCRLEntries {
		return nil
	}
	for _, extension := range list.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) ||
			extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}) ||
			extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 46}) ||
			extension.Critical &&
				!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20}) &&
				!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}) {
			return nil
		}
	}
	if !checkCRLSignature(list, trust.CAPublic) {
		return nil
	}
	for _, revoked := range list.RevokedCertificateEntries {
		for _, extension := range revoked.Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) ||
				extension.Critical &&
					!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 21}) {
				return nil
			}
		}
	}
	return list
}
