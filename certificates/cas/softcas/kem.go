// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// CreateKEMCertificate signs an authorized RFC 9935 leaf without a CSR.
// The caller must already have verified and reserved ACME PoP for Subject.
func (c *SoftCAS) CreateKEMCertificate(
	req *apiv1.CreateKEMCertificateRequest,
) (*apiv1.CreateKEMCertificateResponse, error) {
	if c == nil || req == nil || req.Template == nil || req.Subject == nil ||
		req.Lifetime <= 0 || req.Limits.MaxBytes <= 0 ||
		req.Limits.MaxDepth <= 0 || req.Limits.MaxElements <= 0 {
		return nil, errors.New("invalid ML-KEM certificate request")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}
	if binding := req.Decision; binding != nil {
		chain, err := c.KEMIssuerChain()
		if err != nil || !binding.Valid() || binding.IssuerFingerprint != sha256.Sum256(chain[0]) ||
			req.Template.SerialNumber == nil || req.Template.SerialNumber.String() != binding.Serial {
			return nil, errors.New("KEM reservation no longer matches issuer or serial")
		}
	}
	template := *req.Template
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-req.Backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(req.Lifetime)
	}
	var issuerChain []apiv1.X509Certificate
	var der []byte
	var err error
	switch {
	case c.CompositeSigner != nil || len(c.CompositeCertificateChain) > 0:
		signer, ok := c.CompositeSigner.(composite.CompositeCertificateSigner)
		if !ok || len(c.CompositeCertificateChain) == 0 || c.SLHSigner != nil || len(c.SLHCertificateChain) != 0 ||
			c.Signer != nil || len(c.CertificateChain) != 0 || c.CertificateSigner != nil {
			return nil, errors.New("invalid composite KEM issuer")
		}
		issuerChain = c.CompositeCertificateChain
		der, err = composite.CreateCompositeKEMCertificate(&template, issuerChain[0].RawDER(), req.Subject, signer, req.Limits)
	case c.SLHSigner != nil || len(c.SLHCertificateChain) > 0:
		if c.SLHSigner == nil || len(c.SLHCertificateChain) == 0 || c.Signer != nil || len(c.CertificateChain) != 0 || c.CertificateSigner != nil {
			return nil, errors.New("invalid SLH KEM issuer")
		}
		issuerChain = c.SLHCertificateChain
		der, err = composite.CreateKEMSubjectCertificateFromIssuer(&template, issuerChain[0].RawDER(), req.Subject, c.SLHSigner, req.Limits)
	default:
		chain, signer, loadErr := c.getCertSigner()
		if loadErr != nil || len(chain) == 0 || signer == nil {
			return nil, errors.New("KEM issuer is unavailable")
		}
		for _, cert := range chain {
			if cert == nil {
				return nil, errors.New("missing KEM issuer")
			}
			item, parseErr := apiv1.ParseSigningChainMember(cert.Raw, req.Limits)
			if parseErr != nil {
				return nil, parseErr
			}
			issuerChain = append(issuerChain, item)
		}
		der, err = composite.CreateKEMSubjectCertificateFromIssuer(&template, chain[0].Raw, req.Subject, signer, req.Limits)
	}
	if err != nil {
		return nil, err
	}
	issued, err := apiv1.ParseKEMCertificate(der, req.Subject.Profile(), req.Limits)
	if err != nil {
		return nil, err
	}
	parsed, key, err := issued.KEM()
	wantSPKI, spkiErr := mlkem.MarshalSPKI(req.Subject)
	if err != nil || spkiErr != nil ||
		!bytes.Equal(parsed.RawSubjectPublicKeyInfo, wantSPKI) ||
		key.Profile() != req.Subject.Profile() ||
		!bytes.Equal(parsed.Raw, der) {
		return nil, errors.New("signed ML-KEM certificate is invalid")
	}
	issuerChain = append([]apiv1.X509Certificate(nil), issuerChain...)
	return &apiv1.CreateKEMCertificateResponse{
		Certificate: issued, CertificateChain: issuerChain,
	}, nil
}

// KEMIssuerChain returns a snapshot of the configured signing path without
// invoking a signer. A dynamic callback cannot promise the same key at commit.
func (c *SoftCAS) KEMIssuerChain() ([][]byte, error) {
	if c == nil || c.CertificateSigner != nil {
		return nil, errors.New("KEM needs a stable issuer")
	}
	var result [][]byte
	for _, cert := range c.CertificateChain {
		if cert == nil {
			return nil, errors.New("missing KEM issuer")
		}
		result = append(result, bytes.Clone(cert.Raw))
	}
	for _, chain := range [][]apiv1.X509Certificate{c.SLHCertificateChain, c.CompositeCertificateChain} {
		if len(chain) > 0 && len(result) > 0 {
			return nil, errors.New("ambiguous KEM issuer")
		}
		for _, cert := range chain {
			result = append(result, cert.RawDER())
		}
	}
	if len(result) == 0 || composite.CheckTransportChain(result) != nil {
		return nil, errors.New("invalid KEM issuer chain")
	}
	return result, nil
}
