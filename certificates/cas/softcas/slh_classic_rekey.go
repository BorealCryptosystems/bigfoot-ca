// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto"
	"crypto/x509"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

// signClassicReplacementWithClassicIssuer follows the existing classical
// SoftCAS signer route after the old SLH key and replacement CSR are checked.
func (c *SoftCAS) signClassicReplacementWithClassicIssuer(
	req *apiv1.RenewSLHCertificateRequest, subject crypto.PublicKey,
) (*apiv1.RenewSLHCertificateResponse, error) {
	if subject == nil {
		return nil, errors.New("classical replacement key is invalid")
	}
	template := *req.Template
	template.PublicKey = subject
	issued, err := c.RenewCertificate(&apiv1.RenewCertificateRequest{
		Template: &template, Lifetime: req.Lifetime, Backdate: req.Backdate,
	})
	if err != nil || issued == nil || issued.Certificate == nil ||
		len(issued.CertificateChain) == 0 || issued.CertificateChain[0] == nil {
		return nil, errors.New("classical replacement issuance failed")
	}
	spki, err := x509.MarshalPKIXPublicKey(subject)
	if err != nil || !bytes.Equal(issued.Certificate.RawSubjectPublicKeyInfo, spki) ||
		issued.Certificate.CheckSignatureFrom(issued.CertificateChain[0]) != nil {
		return nil, errors.New("classical replacement key or issuer is invalid")
	}
	certificate, err := apiv1.ParseClassicCertificate(issued.Certificate.Raw)
	if err != nil {
		return nil, errors.Wrap(err, "parse classical replacement certificate")
	}
	issuerChain := make([]apiv1.X509Certificate, 0, len(issued.CertificateChain))
	for _, current := range issued.CertificateChain {
		if current == nil {
			return nil, errors.New("classical replacement chain is invalid")
		}
		item, parseErr := apiv1.ParseClassicCertificate(current.Raw)
		if parseErr != nil {
			return nil, errors.New("classical replacement chain is invalid")
		}
		issuerChain = append(issuerChain, item)
	}
	return &apiv1.RenewSLHCertificateResponse{
		Certificate: certificate, CertificateChain: issuerChain,
	}, nil
}
