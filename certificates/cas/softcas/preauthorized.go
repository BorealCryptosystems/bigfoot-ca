// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type preparedPreauthorizedIssuer struct {
	classicChain   []*x509.Certificate
	classicSigner  crypto.Signer
	slhChain       []apiv1.X509Certificate
	slhSign        crypto.Signer
	slhLimit       composite.DERLimits
	compositeChain []apiv1.X509Certificate
	compositeSign  apiv1.CompositeIssuerSigner
	compositeLimit composite.DERLimits
	fingerprint    [32]byte
}

type preSignCompositeIssuer interface {
	CreateCertificateFromIssuerWithPreSign(
		*x509.Certificate, *composite.Certificate, *composite.PublicKey,
		composite.DERLimits, func(int) error,
	) ([]byte, error)
}

// PreparePreauthorizedIssuer captures the actual SoftCAS chain and signer
// before an order reserves its issuer and serial. Other CAS implementations
// must implement the optional interface explicitly or finalization refuses.
func (c *SoftCAS) PreparePreauthorizedIssuer() (
	apiv1.PreparedPreauthorizedIssuer, error,
) {
	p, err := c.prepareSigningIssuer()
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (c *SoftCAS) prepareSigningIssuer() (*preparedPreauthorizedIssuer, error) {
	if c == nil {
		return nil, errors.New("certificate authority service is absent")
	}
	if c.SLHSigner != nil || len(c.SLHCertificateChain) != 0 {
		if err := c.requireSLHIssuer(); err != nil {
			return nil, err
		}
		chain := append([]apiv1.X509Certificate(nil), c.SLHCertificateChain...)
		if len(chain[0].RawDER()) == 0 {
			return nil, errors.New("SLH issuer chain is invalid")
		}
		return &preparedPreauthorizedIssuer{
			slhChain:    chain,
			slhSign:     c.SLHSigner,
			slhLimit:    c.SLHDERLimits,
			fingerprint: sha256.Sum256(chain[0].RawDER()),
		}, nil
	}
	if c.CompositeSigner != nil || len(c.CompositeCertificateChain) != 0 {
		if len(c.CertificateChain) != 0 || c.Signer != nil ||
			c.CertificateSigner != nil || c.SLHSigner != nil ||
			len(c.SLHCertificateChain) != 0 ||
			c.CompositeSigner == nil || len(c.CompositeCertificateChain) == 0 {
			return nil, errors.New("composite issuer is not configured")
		}
		chain := make([]apiv1.X509Certificate, 0,
			len(c.CompositeCertificateChain))
		for _, item := range c.CompositeCertificateChain {
			parsed, err := apiv1.ParseSigningChainMember(item.RawDER(), c.CompositeDERLimits)
			if err != nil {
				return nil, errors.New("composite issuer chain is invalid")
			}
			chain = append(chain, parsed)
		}
		return &preparedPreauthorizedIssuer{
			compositeChain: chain,
			compositeSign:  c.CompositeSigner,
			compositeLimit: c.CompositeDERLimits,
			fingerprint:    sha256.Sum256(chain[0].RawDER()),
		}, nil
	}
	chain, signer, err := c.getCertSigner()
	if err != nil || signer == nil || len(chain) == 0 ||
		c.SLHSigner != nil || len(c.SLHCertificateChain) != 0 {
		return nil, errors.New("classic issuer is not configured")
	}
	copyChain := make([]*x509.Certificate, 0, len(chain))
	for _, certificate := range chain {
		if certificate == nil {
			return nil, errors.New("classic issuer chain is invalid")
		}
		parsed, err := x509.ParseCertificate(certificate.Raw)
		if err != nil {
			return nil, errors.New("classic issuer chain is invalid")
		}
		copyChain = append(copyChain, parsed)
	}
	return &preparedPreauthorizedIssuer{
		classicChain:  copyChain,
		classicSigner: signer,
		fingerprint:   sha256.Sum256(copyChain[0].Raw),
	}, nil
}

func (p *preparedPreauthorizedIssuer) IssuerFingerprint() [32]byte {
	if p == nil {
		return [32]byte{}
	}
	return p.fingerprint
}

func (p *preparedPreauthorizedIssuer) checkClaim(
	claim apiv1.PreauthorizedSignClaim, csrDER []byte,
	serial *big.Int,
) error {
	if p == nil || claim.Begin == nil || claim.CSRHash == [32]byte{} ||
		claim.IssuerFingerprint == [32]byte{} ||
		claim.IssuerFingerprint != p.fingerprint ||
		serial == nil || serial.Sign() <= 0 ||
		serial.String() != claim.Serial ||
		len(csrDER) == 0 || sha256.Sum256(csrDER) != claim.CSRHash {
		return errors.New("preauthorized signing claim differs")
	}
	return nil
}

func (p *preparedPreauthorizedIssuer) CreateCertificate(
	req *apiv1.CreateCertificateRequest,
	claim apiv1.PreauthorizedSignClaim,
) (*apiv1.CreateCertificateResponse, error) {
	if p == nil || p.classicSigner == nil || len(p.classicChain) == 0 ||
		len(p.classicChain) >= composite.MaxTransportCertificates ||
		req == nil || req.Template == nil || req.CSR == nil ||
		req.Lifetime <= 0 || req.CSR.CheckSignature() != nil ||
		p.checkClaim(claim, req.CSR.Raw, req.Template.SerialNumber) != nil {
		return nil, errors.New("invalid preauthorized classic certificate request")
	}
	template := *req.Template
	template.SerialNumber = new(big.Int).Set(req.Template.SerialNumber)
	if template.NotBefore.IsZero() {
		template.NotBefore = now().Add(-req.Backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = now().Add(req.Lifetime)
	}
	templateSPKI, err := x509.MarshalPKIXPublicKey(template.PublicKey)
	if err != nil || !bytes.Equal(templateSPKI,
		req.CSR.RawSubjectPublicKeyInfo) {
		return nil, errors.New("preauthorized subject key differs from CSR")
	}
	issuer := p.classicChain[0]
	template.Issuer = issuer.Subject
	if template.SignatureAlgorithm == 0 {
		if selected, ok := p.classicSigner.(apiv1.SignatureAlgorithmGetter); ok {
			template.SignatureAlgorithm = selected.SignatureAlgorithm()
		} else if _, ok := issuer.PublicKey.(*rsa.PublicKey); ok &&
			isRSA(issuer.SignatureAlgorithm) {
			template.SignatureAlgorithm = issuer.SignatureAlgorithm
		}
	}
	preflightSigner, err := x509util.NewPreSignCertificateSigner(
		p.classicSigner, issuer, p.classicChain,
		composite.MaxTransportChainDERBytes,
		func(leafBytes, chainBytes int) error {
			if claim.CheckSize != nil {
				if err := claim.CheckSize(leafBytes, chainBytes); err != nil {
					return err
				}
			}
			return claim.Begin()
		})
	if err != nil {
		return nil, err
	}
	certificate, err := x509util.CreateCertificate(&template, issuer,
		req.CSR.PublicKey, preflightSigner)
	if err != nil {
		return nil, err
	}
	if certificate.SerialNumber == nil ||
		certificate.SerialNumber.String() != claim.Serial ||
		certificate.CheckSignatureFrom(issuer) != nil ||
		!bytes.Equal(certificate.RawSubjectPublicKeyInfo,
			req.CSR.RawSubjectPublicKeyInfo) {
		return nil, errors.New("preauthorized classic certificate differs")
	}
	return &apiv1.CreateCertificateResponse{
		Certificate:      certificate,
		CertificateChain: append([]*x509.Certificate(nil), p.classicChain...),
	}, nil
}

func (p *preparedPreauthorizedIssuer) CreateCompositeCertificate(
	req *apiv1.CreateCompositeCertificateRequest,
	claim apiv1.PreauthorizedSignClaim,
) (*apiv1.CreateCompositeCertificateResponse, error) {
	if p == nil || req == nil || req.Template == nil || req.Lifetime <= 0 ||
		p.checkClaim(claim, req.CSR.RawDER(), req.Template.SerialNumber) != nil {
		return nil, errors.New("invalid preauthorized composite certificate request")
	}
	request, err := req.CSR.Composite()
	if err != nil || p.compositeSign == nil {
		return p.createMixed(req, &claim)
	}
	if len(p.compositeChain) == 0 || !request.Profile().Available() {
		return nil, errors.New("preauthorized composite CSR is invalid")
	}
	issuer, err := p.compositeChain[0].CompositeIssuer()
	if err != nil || issuer.SubjectPublicKey().Profile() != p.compositeSign.Profile() {
		return nil, errors.New("preauthorized composite issuer differs")
	}
	template := *req.Template
	template.SerialNumber = new(big.Int).Set(req.Template.SerialNumber)
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-req.Backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(req.Lifetime)
	}
	issuerWithPreSign, ok := p.compositeSign.(preSignCompositeIssuer)
	if !ok || len(p.compositeChain) >= composite.MaxTransportCertificates {
		return nil, errors.New("composite pre-sign bound is unavailable")
	}
	chainBytes := 0
	for _, item := range p.compositeChain {
		der := item.RawDER()
		if len(der) == 0 ||
			len(der) > composite.MaxTransportChainDERBytes-chainBytes {
			return nil, errors.New("composite issuer chain exceeds transport bound")
		}
		chainBytes += len(der)
	}
	der, err := issuerWithPreSign.CreateCertificateFromIssuerWithPreSign(
		&template, issuer, request.SubjectPublicKey(), p.compositeLimit,
		func(leafDERUpperBound int) error {
			if leafDERUpperBound <= 0 ||
				leafDERUpperBound > composite.MaxTransportChainDERBytes-chainBytes {
				return errors.New("composite certificate exceeds transport bound")
			}
			if claim.CheckSize != nil {
				if err := claim.CheckSize(leafDERUpperBound, chainBytes); err != nil {
					return err
				}
			}
			return claim.Begin()
		})
	if err != nil {
		return nil, err
	}
	certificate, err := apiv1.ParseCompositeCertificate(der,
		issuer.SubjectPublicKey().Profile(), p.compositeLimit)
	if err != nil {
		return nil, errors.New("preauthorized composite result is invalid")
	}
	parsed, err := certificate.Composite()
	if err != nil || parsed.SubjectPublicKey().Profile() != request.Profile() ||
		!bytes.Equal(parsed.SubjectPublicKey().Bytes(), request.SubjectPublicKey().Bytes()) ||
		parsed.VerifySignature(issuer.SubjectPublicKey()) != nil {
		return nil, errors.New("preauthorized composite result differs")
	}
	metadata, err := parsed.Metadata()
	if err != nil || metadata.SerialNumber == nil ||
		metadata.SerialNumber.String() != claim.Serial {
		return nil, errors.New("preauthorized composite serial differs")
	}
	return &apiv1.CreateCompositeCertificateResponse{
		Certificate: certificate,
		CertificateChain: append([]apiv1.X509Certificate(nil),
			p.compositeChain...),
	}, nil
}

var _ apiv1.PreauthorizedCertificateAuthorityService = (*SoftCAS)(nil)
