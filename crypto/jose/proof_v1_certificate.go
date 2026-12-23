// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ProofV1Certificate exposes a parsed authentication leaf. Only the subject
// key signs the proof. Verifying the proof does not validate its issuer.
type ProofV1Certificate interface {
	Metadata() (*x509.Certificate, error)
	SubjectPublicKeyInfoDER() []byte
	SubjectPublicKey() (crypto.PublicKey, error)
}

type mixedProofLeaf struct {
	der    []byte
	limits composite.DERLimits
	spki   []byte
}

func (c *mixedProofLeaf) Metadata() (*x509.Certificate, error) {
	return composite.ParseMixedCertificate(c.der, c.limits)
}
func (c *mixedProofLeaf) SubjectPublicKeyInfoDER() []byte {
	return bytes.Clone(c.spki)
}
func (c *mixedProofLeaf) SubjectPublicKey() (crypto.PublicKey, error) {
	parsed, err := c.Metadata()
	if err != nil {
		return nil, err
	}
	return parsed.PublicKey, nil
}

// ParseProofV1Certificate selects a non-composite proof key under an SLH
// or composite issuer, or an SLH key under a native issuer. It does not
// establish trust. The caller must verify the original DER chain separately.
func ParseProofV1Certificate(der []byte, limits composite.DERLimits) (ProofV1Certificate, error) {
	if len(der) == 0 || len(der) > limits.MaxBytes {
		return nil, errors.New("invalid proof leaf size")
	}
	if !composite.HasRFC10073CertificateSignature(der) {
		leaf, err := composite.ParseSLHCertificate(der, limits)
		if err != nil {
			return nil, err
		}
		return leaf, nil
	}
	parsed, err := composite.ParseMixedCertificate(der, limits)
	if err != nil || parsed.PublicKey == nil {
		return nil, errors.New("invalid mixed proof leaf")
	}
	if _, compositeSubject := parsed.PublicKey.(*composite.PublicKey); compositeSubject {
		return nil, errors.New("a composite subject requires composite proof")
	}
	return &mixedProofLeaf{der: bytes.Clone(der), limits: limits, spki: bytes.Clone(parsed.RawSubjectPublicKeyInfo)}, nil
}
