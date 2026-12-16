// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// SLHCertificate is one parsed certificate with an SLH subject key or SLH
// issuer signature. Parsing and VerifySignature do not establish trust,
// issuer authorization, validity or revocation. For a trust decision use a
// VerifySLHChain* entry with an explicitly selected anchor.
type SLHCertificate struct {
	rawDER      []byte
	subjectSPKI []byte
	node        pathSignedCertificate
}

// ParseSLHCertificate accepts a bounded DER certificate whose SPKI or issuer
// signature uses one RFC 9909 profile. It rejects composite RFC 10073 and
// unrecognized keys. DERLimits are bytes, nesting depth and element count.
func ParseSLHCertificate(der []byte, limits DERLimits) (*SLHCertificate, error) {
	node, err := parsePathSignedCertificate(der, limits, true)
	if err != nil || !node.hasSLH() {
		return nil, ErrSLHPath
	}
	metadata := node.classical
	if node.slh != nil {
		metadata = node.slh.metadata
	}
	if metadata == nil || node.subjectKey == nil {
		return nil, ErrSLHPath
	}
	return &SLHCertificate{
		rawDER:      bytes.Clone(der),
		subjectSPKI: bytes.Clone(metadata.RawSubjectPublicKeyInfo),
		node:        node,
	}, nil
}

// RawDER returns a fresh copy of the signed certificate bytes.
func (certificate *SLHCertificate) RawDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.rawDER)
}

// SubjectPublicKeyInfoDER returns a fresh copy of the signed SPKI.
func (certificate *SLHCertificate) SubjectPublicKeyInfoDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.subjectSPKI)
}

// SubjectPublicKey reparses the signed SPKI into a new key value. It refuses
// an unsupported key rather than returning nil as a successful Go parse.
func (certificate *SLHCertificate) SubjectPublicKey() (crypto.PublicKey, error) {
	if certificate == nil || len(certificate.subjectSPKI) == 0 {
		return nil, ErrSLHPath
	}
	if key, err := slhdsa.ParseSPKI(certificate.subjectSPKI); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKIXPublicKey(certificate.subjectSPKI)
	if err != nil || key == nil {
		return nil, ErrSLHPath
	}
	return key, nil
}

// VerifySignature checks the original TBS against the separately parsed
// issuer key. It does not authorize the issuer or validate a path.
func (certificate *SLHCertificate) VerifySignature(issuer *SLHCertificate) error {
	if certificate == nil || issuer == nil ||
		certificate.node.verifySignature(issuer.node) != nil {
		return ErrSLHPath
	}
	return nil
}

// Metadata projects Go X.509 fields with a non-nil subject public key bound
// to the signed SPKI. It does not turn parsing into a trust decision; Go's
// SignatureAlgorithm can remain Unknown for SLH.
func (certificate *SLHCertificate) Metadata() (*x509.Certificate, error) {
	if certificate == nil {
		return nil, ErrSLHMetadata
	}
	return projectSLHPathMetadata(certificate.rawDER,
		certificate.subjectSPKI, certificate.node.subjectKey)
}
