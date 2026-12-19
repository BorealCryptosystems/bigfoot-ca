// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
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
	chain, signer, err := c.getCertSigner()
	if err != nil || len(chain) == 0 || chain[0] == nil || signer == nil {
		return nil, errors.New("ML-KEM issuer signer is unavailable")
	}
	template := *req.Template
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-req.Backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(req.Lifetime)
	}
	der, err := composite.CreateKEMSubjectCertificateFromIssuer(
		&template, chain[0].Raw, req.Subject, signer, req.Limits)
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
		parsed.CheckSignatureFrom(chain[0]) != nil {
		return nil, errors.New("signed ML-KEM certificate is invalid")
	}
	issuerChain := make([]apiv1.X509Certificate, 0, len(chain))
	for _, certificate := range chain {
		if certificate == nil {
			return nil, errors.New("ML-KEM issuer chain is invalid")
		}
		item, err := apiv1.ParseClassicCertificate(certificate.Raw)
		if err != nil {
			return nil, errors.New("ML-KEM issuer chain is invalid")
		}
		issuerChain = append(issuerChain, item)
	}
	return &apiv1.CreateKEMCertificateResponse{
		Certificate: issued, CertificateChain: issuerChain,
	}, nil
}
