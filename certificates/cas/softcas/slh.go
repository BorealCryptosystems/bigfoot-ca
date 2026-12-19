// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateSLHCertificate signs an authorized template with the selected SLH
// issuer. The signed CSR, not a template field, owns the subject public key.
func (c *SoftCAS) CreateSLHCertificate(req *apiv1.CreateSLHCertificateRequest) (*apiv1.CreateSLHCertificateResponse, error) {
	if c == nil || req == nil || req.Template == nil || req.Lifetime == 0 {
		return nil, errors.New("invalid SLH certificate request")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}
	subject, err := slhRequestSubjectKey(req.CSR)
	if err != nil {
		return nil, err
	}
	if c.SLHSigner == nil && len(c.SLHCertificateChain) == 0 {
		slhRequest, err := req.CSR.SLH()
		if err != nil {
			return nil, errors.New("SLH subject CSR is invalid")
		}
		return c.signSLHSubjectWithClassicIssuer(req.Template,
			slhRequest.PublicKey(), req.Lifetime, req.Backdate)
	}
	return c.signSLHCertificate(req.Template, subject, req.Lifetime, req.Backdate)
}

func (c *SoftCAS) signSLHSubjectWithClassicIssuer(templateInput *x509.Certificate,
	subject *slhdsa.PublicKey, lifetime, backdate time.Duration,
) (*apiv1.CreateSLHCertificateResponse, error) {
	if err := rejectReservedNativeSerial(templateInput); err != nil {
		return nil, err
	}
	if subject == nil {
		return nil, errors.New("SLH subject key is invalid")
	}
	chain, signer, err := c.getCertSigner()
	if err != nil || len(chain) == 0 || chain[0] == nil || signer == nil {
		return nil, errors.New("classical issuer signer is unavailable")
	}
	template := *templateInput
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(lifetime)
	}
	der, err := composite.CreateSLHSubjectCertificateFromIssuer(&template,
		chain[0].Raw, subject, signer, c.SLHDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "sign SLH subject certificate")
	}
	issued, err := apiv1.ParseSLHCertificate(der, c.SLHDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "parse signed SLH subject certificate")
	}
	parsed, err := issued.SLH()
	if err != nil {
		return nil, errors.New("signed SLH subject certificate is invalid")
	}
	expectedSPKI, err := slhdsa.MarshalSPKI(subject)
	if err != nil || !bytes.Equal(parsed.SubjectPublicKeyInfoDER(), expectedSPKI) {
		return nil, errors.New("signed SLH subject key differs from CSR")
	}
	issuerChain := make([]apiv1.X509Certificate, 0, len(chain))
	for _, certificate := range chain {
		if certificate == nil {
			return nil, errors.New("classical issuer chain is invalid")
		}
		item, err := apiv1.ParseClassicCertificate(certificate.Raw)
		if err != nil {
			return nil, errors.New("classical issuer chain is invalid")
		}
		issuerChain = append(issuerChain, item)
	}
	return &apiv1.CreateSLHCertificateResponse{
		Certificate: issued, CertificateChain: issuerChain,
	}, nil
}

// RenewSLHCertificate only signs after the authority has authenticated and
// authorized the old certificate and checked its revocation state. A new CSR
// proves possession of a replacement SLH or classical key; nil keeps the
// old key.
func (c *SoftCAS) RenewSLHCertificate(req *apiv1.RenewSLHCertificateRequest) (*apiv1.RenewSLHCertificateResponse, error) {
	if c == nil || req == nil || req.Template == nil || req.Lifetime == 0 {
		return nil, errors.New("invalid SLH renewal request")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}
	if c.SLHSigner == nil && len(c.SLHCertificateChain) == 0 {
		return c.renewSLHSubjectWithClassicIssuer(req)
	}
	if err := c.requireSLHIssuer(); err != nil {
		return nil, err
	}
	old, err := req.OldCertificate.SLH()
	if err != nil {
		return nil, errors.New("invalid old SLH certificate")
	}
	issuer, err := c.SLHCertificateChain[0].SLH()
	if len(req.OldIssuerDER) != 0 {
		issuer, err = composite.ParseSLHCertificate(req.OldIssuerDER,
			c.SLHDERLimits)
	}
	if err != nil || old.VerifySignature(issuer) != nil {
		return nil, errors.New("old SLH certificate does not match issuer")
	}
	oldMetadata, oldErr := old.Metadata()
	issuerMetadata, issuerErr := issuer.Metadata()
	if oldErr != nil || issuerErr != nil ||
		!bytes.Equal(oldMetadata.RawIssuer, issuerMetadata.RawSubject) {
		return nil, errors.New("old SLH certificate issuer differs")
	}
	subject, err := old.SubjectPublicKey()
	if err != nil {
		return nil, errors.New("old SLH subject key is invalid")
	}
	if req.NewCSR != nil {
		subject, err = slhRequestSubjectKey(*req.NewCSR)
		if err != nil {
			return nil, errors.New("invalid SLH rekey CSR")
		}
	}
	return c.signSLHCertificate(req.Template, subject, req.Lifetime, req.Backdate)
}

func (c *SoftCAS) renewSLHSubjectWithClassicIssuer(
	req *apiv1.RenewSLHCertificateRequest,
) (*apiv1.RenewSLHCertificateResponse, error) {
	old, err := req.OldCertificate.SLH()
	if err != nil {
		return nil, errors.New("old SLH subject certificate is invalid")
	}
	chain, _, err := c.getCertSigner()
	if err != nil || len(chain) == 0 || chain[0] == nil {
		return nil, errors.New("classical issuer is unavailable")
	}
	oldIssuer := chain[0]
	if len(req.OldIssuerDER) != 0 {
		oldIssuer, err = x509.ParseCertificate(req.OldIssuerDER)
		if err != nil || oldIssuer.PublicKey == nil {
			return nil, errors.New("historical classical issuer is invalid")
		}
	}
	oldGo, err := x509.ParseCertificate(old.RawDER())
	if err != nil || oldGo.CheckSignatureFrom(oldIssuer) != nil ||
		!bytes.Equal(oldGo.RawIssuer, oldIssuer.RawSubject) {
		return nil, errors.New("old SLH subject does not match current issuer")
	}
	subject, ok := oldGo.PublicKey.(*slhdsa.PublicKey)
	if !ok {
		public, parseErr := old.SubjectPublicKey()
		subject, ok = public.(*slhdsa.PublicKey)
		if parseErr != nil || !ok {
			return nil, errors.New("old SLH subject key is invalid")
		}
	}
	if req.NewCSR != nil {
		if newRequest, parseErr := req.NewCSR.SLH(); parseErr == nil {
			if newRequest.PublicKey() == nil {
				return nil, errors.New("SLH replacement CSR is invalid")
			}
			subject = newRequest.PublicKey()
		} else if classicRequest, parseErr := req.NewCSR.Classic(); parseErr == nil {
			if classicRequest.PublicKey == nil || classicRequest.CheckSignature() != nil {
				return nil, errors.New("classical replacement CSR is invalid")
			}
			return c.signClassicReplacementWithClassicIssuer(req,
				classicRequest.PublicKey)
		} else {
			return nil, errors.New("replacement CSR is invalid")
		}
	}
	return c.signSLHSubjectWithClassicIssuer(req.Template, subject,
		req.Lifetime, req.Backdate)
}

// slhRequestSubjectKey takes the key only from a signed request. An SLH
// issuer can sign either an RFC 9909 subject or a Go-supported X.509 subject.
func slhRequestSubjectKey(request apiv1.X509Request) (crypto.PublicKey, error) {
	if slh, err := request.SLH(); err == nil && slh.PublicKey() != nil {
		return slh.PublicKey(), nil
	}
	if classic, err := request.Classic(); err == nil && classic.PublicKey != nil &&
		classic.CheckSignature() == nil {
		return classic.PublicKey, nil
	}
	return nil, errors.New("invalid certificate request for SLH issuer")
}

// CreateSLHCRL signs the existing Step-CA CRL template with the same issuer.
func (c *SoftCAS) CreateSLHCRL(req *apiv1.CreateCRLRequest) (*apiv1.CreateCRLResponse, error) {
	if c == nil || req == nil || req.RevocationList == nil {
		return nil, errors.New("invalid SLH CRL request")
	}
	if err := c.requireSLHIssuer(); err != nil {
		return nil, err
	}
	der, err := composite.CreateSLHRevocationListFromIssuer(
		req.RevocationList, c.SLHCertificateChain[0].RawDER(),
		c.SLHSigner, c.SLHDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "sign SLH CRL")
	}
	return &apiv1.CreateCRLResponse{CRL: der}, nil
}

func (c *SoftCAS) signSLHCertificate(templateInput *x509.Certificate,
	subject crypto.PublicKey, lifetime, backdate time.Duration,
) (*apiv1.CreateSLHCertificateResponse, error) {
	if err := rejectReservedNativeSerial(templateInput); err != nil {
		return nil, err
	}
	if err := c.requireSLHIssuer(); err != nil {
		return nil, err
	}
	issuer, err := c.SLHCertificateChain[0].SLH()
	if err != nil {
		return nil, errors.New("invalid SLH issuer certificate")
	}
	template := *templateInput
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(lifetime)
	}
	der, err := composite.CreateSLHCertificateFromIssuer(&template,
		issuer.RawDER(), subject, c.SLHSigner, c.SLHDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "sign SLH certificate")
	}
	certificate, err := apiv1.ParseSLHCertificate(der, c.SLHDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "parse signed SLH certificate")
	}
	parsed, err := certificate.SLH()
	if err != nil || parsed.VerifySignature(issuer) != nil {
		return nil, errors.New("SLH certificate signature is invalid")
	}
	return &apiv1.CreateSLHCertificateResponse{
		Certificate: certificate,
		CertificateChain: append([]apiv1.X509Certificate(nil),
			c.SLHCertificateChain...),
	}, nil
}

func (c *SoftCAS) requireSLHIssuer() error {
	if c == nil || c.SLHSigner == nil || len(c.SLHCertificateChain) == 0 ||
		len(c.CertificateChain) != 0 || c.Signer != nil ||
		c.CertificateSigner != nil || len(c.CompositeCertificateChain) != 0 ||
		c.CompositeSigner != nil {
		return errors.New("SLH issuer is not exclusively configured")
	}
	return nil
}
