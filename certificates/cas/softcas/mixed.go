// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func (p *preparedPreauthorizedIssuer) createMixed(req *apiv1.CreateCompositeCertificateRequest,
	claim *apiv1.PreauthorizedSignClaim,
) (*apiv1.CreateCompositeCertificateResponse, error) {
	csr, err := req.CSR.SignatureProjection()
	if err != nil || csr.PublicKey == nil || len(csr.RawSubjectPublicKeyInfo) == 0 {
		return nil, errors.New("invalid mixed signing request")
	}
	return p.signMixed(req.Template, csr.PublicKey, csr.RawSubjectPublicKeyInfo, req.Limits,
		req.Lifetime, req.Backdate, claim)
}

// A rotation can change the issuer's signature family. Only the authority
// can supply a historical issuer after authenticating the complete path.
func (c *SoftCAS) renewMixed(req *apiv1.RenewCompositeCertificateRequest) (*apiv1.RenewCompositeCertificateResponse, error) {
	p, err := c.prepareSigningIssuer()
	if err != nil {
		return nil, err
	}
	chain, limits, err := p.signatureChain(req.Limits)
	if err != nil {
		return nil, err
	}
	oldIssuer := req.OldIssuerDER
	if len(oldIssuer) == 0 {
		oldIssuer = chain[0].RawDER()
	}
	raw := req.OldCertificate.RawDER()
	old, err := composite.ParseMixedCertificate(raw, limits)
	if err != nil || old.IsCA || composite.CheckMixedIssuer(raw, oldIssuer, limits) != nil {
		return nil, errors.New("invalid previous signing certificate or issuer")
	}
	subject, spki := old.PublicKey, old.RawSubjectPublicKeyInfo
	if req.NewCSR != nil {
		replacement, err := req.NewCSR.SignatureProjection()
		if err != nil || replacement.PublicKey == nil || bytes.Equal(replacement.RawSubjectPublicKeyInfo, spki) {
			return nil, errors.New("invalid mixed rekey request")
		}
		prior, hadPair := subject.(*composite.PublicKey)
		next, hasPair := replacement.PublicKey.(*composite.PublicKey)
		if hadPair != hasPair || hadPair && !next.Replaces(prior) {
			return nil, errors.New("composite rekey must replace both components of the same profile")
		}
		subject, spki = replacement.PublicKey, replacement.RawSubjectPublicKeyInfo
	}
	if key, ok := subject.(*composite.PublicKey); ok && c.CompositeSigner != nil {
		return c.signCompositeCertificate(req.Template, key, key.Profile(), req.Lifetime, req.Backdate)
	}
	return p.signMixed(req.Template, subject, spki, limits, req.Lifetime, req.Backdate, nil)
}

func (p *preparedPreauthorizedIssuer) signatureChain(limits composite.DERLimits) ([]apiv1.X509Certificate, composite.DERLimits, error) {
	var chain []apiv1.X509Certificate
	switch {
	case p.compositeSign != nil:
		limits = p.compositeLimit
		chain = p.compositeChain
	case p.slhSign != nil:
		limits = p.slhLimit
		chain = p.slhChain
	case p.classicSigner != nil:
		for _, cert := range p.classicChain {
			member, err := apiv1.ParseSigningChainMember(cert.Raw, limits)
			if err != nil {
				return nil, limits, err
			}
			chain = append(chain, member)
		}
	}
	if len(chain) == 0 || len(chain) >= composite.MaxTransportCertificates ||
		sha256.Sum256(chain[0].RawDER()) != p.fingerprint {
		return nil, limits, errors.New("invalid mixed signing chain")
	}
	return chain, limits, nil
}

// The callback runs after the TBS and size checks, before any private-key
// operation. A native request has no claim and still enforces chain bounds.
func (p *preparedPreauthorizedIssuer) signMixed(input *x509.Certificate, subject crypto.PublicKey,
	spki []byte, limits composite.DERLimits, lifetime, backdate time.Duration, claim *apiv1.PreauthorizedSignClaim,
) (*apiv1.CreateCompositeCertificateResponse, error) {
	chain, limits, err := p.signatureChain(limits)
	if err != nil {
		return nil, err
	}
	template := *input
	if input.SerialNumber != nil {
		template.SerialNumber = new(big.Int).Set(input.SerialNumber)
	}
	current := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = current.Add(-backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = current.Add(lifetime)
	}
	chainBytes := 0
	for _, certificate := range chain {
		n := len(certificate.RawDER())
		if n == 0 || n > composite.MaxTransportChainDERBytes-chainBytes {
			return nil, errors.New("mixed issuer chain exceeds transport bound")
		}
		chainBytes += n
	}
	before := func(upper int) error {
		if upper <= 0 || upper > composite.MaxTransportChainDERBytes-chainBytes {
			return errors.New("mixed certificate exceeds transport bound")
		}
		if claim == nil {
			return nil
		}
		if claim.CheckSize != nil {
			if err := claim.CheckSize(upper, chainBytes); err != nil {
				return err
			}
		}
		return claim.Begin()
	}
	issuer := chain[0].RawDER()
	var der []byte
	pair, isPair := subject.(*composite.PublicKey)
	if p.compositeSign != nil {
		signer, ok := p.compositeSign.(composite.CompositeCertificateSigner)
		if !ok || isPair {
			return nil, errors.New("mixed certificate needs a non-composite subject and a bound composite signer")
		}
		der, err = composite.CreateMixedCertificateWithPreSign(&template, issuer, subject, signer, limits, before)
	} else {
		signer := p.classicSigner
		if p.slhSign != nil {
			signer = p.slhSign
		}
		if !isPair || pair == nil || signer == nil {
			return nil, errors.New("mixed certificate needs a composite subject and a non-composite signer")
		}
		der, err = composite.CreateCompositeSubjectCertificateWithPreSign(&template, issuer, pair, signer, limits, before)
	}
	if err != nil {
		return nil, err
	}
	certificate, err := apiv1.ParseMixedCertificate(der, limits)
	if err != nil {
		return nil, err
	}
	parsed, err := certificate.Mixed()
	if err != nil || parsed.SerialNumber == nil ||
		(template.SerialNumber != nil && parsed.SerialNumber.Cmp(template.SerialNumber) != 0) ||
		!bytes.Equal(parsed.RawSubjectPublicKeyInfo, spki) || composite.CheckMixedIssuer(der, issuer, limits) != nil {
		return nil, errors.New("signed mixed certificate differs from authorized request")
	}
	return &apiv1.CreateCompositeCertificateResponse{
		Certificate:      certificate,
		CertificateChain: append([]apiv1.X509Certificate(nil), chain...),
	}, nil
}
