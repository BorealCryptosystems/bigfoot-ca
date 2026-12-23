// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func signatureModel(req casapi.X509Request, options ...x509util.Option) (*x509util.Certificate, error) {
	if csr, err := req.Composite(); err == nil {
		return x509util.NewCertificateFromCompositeRequest(csr, options...)
	}
	if csr, err := req.SLH(); err == nil {
		return x509util.NewCertificateFromSLHRequest(csr, options...)
	}
	csr, err := req.Classic()
	if err != nil {
		return nil, err
	}
	return x509util.NewCertificate(csr, options...)
}

// Validate the current in-memory path, including a possible change of
// algorithm between adjacent issuers. Only configured roots can terminate it.
func (a *Authority) currentSigningPath() bool {
	if len(a.intermediateX509Certs) == 0 || len(a.intermediateX509Certs) >= composite.MaxTransportCertificates || len(a.rootX509Certs) > maxCompositeIssuerCertificates {
		return false
	}
	path := make([][]byte, len(a.intermediateX509Certs))
	for i, issuer := range a.intermediateX509Certs {
		if issuer == nil {
			return false
		}
		path[len(path)-1-i] = issuer.Raw
	}
	options := composite.ChainOptions{
		Time: time.Now().UTC(), Purpose: x509.ExtKeyUsageAny, DERLimits: issuerDERLimits,
		MaxCertificates: composite.MaxTransportCertificates, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	for _, root := range a.rootX509Certs {
		if root == nil || composite.ValidateMixedTrustAnchor(root.Raw, options.Time, issuerDERLimits) != nil {
			continue
		}
		candidate := path
		if bytes.Equal(root.Raw, candidate[0]) {
			candidate = candidate[1:]
		}
		if _, err := composite.VerifyMixedIssuerChain(root.Raw, candidate, options); err == nil {
			return true
		}
	}
	return false
}

// The legacy composite store only accepts all-composite chains.
func requiresMixedStore(chain []casapi.X509Certificate) bool {
	for _, member := range chain {
		if _, err := member.Composite(); err != nil {
			return true
		}
	}
	return false
}

func (a *Authority) matchesIssuerPath(chain []casapi.X509Certificate) bool {
	if len(chain) == 0 || len(chain) != len(a.intermediateX509Certs) {
		return false
	}
	for i, issuer := range chain {
		if a.intermediateX509Certs[i] == nil || !bytes.Equal(issuer.RawDER(), a.intermediateX509Certs[i].Raw) {
			return false
		}
	}
	return true
}

// The chain sent back by the signer cannot introduce a different parent.
// Compare the exact CSR SPKI, including all algorithm parameters.
func (a *Authority) checkSignatureResult(req casapi.X509Request, leaf casapi.X509Certificate, chain []casapi.X509Certificate) error {
	if !a.matchesIssuerPath(chain) {
		return errors.New("issuer path mismatch")
	}
	csr, err := x509.ParseCertificateRequest(req.RawDER())
	if err != nil {
		return err
	}
	issued, err := x509.ParseCertificate(leaf.RawDER())
	if err != nil || issued.IsCA || len(csr.RawSubjectPublicKeyInfo) == 0 || !bytes.Equal(issued.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return errors.New("signed subject mismatch")
	}
	if strict, err := leaf.Composite(); err == nil {
		issuer, err := chain[0].CompositeIssuer()
		if err != nil || !bytes.Equal(strict.IssuerDER(), issuer.SubjectDER()) || strict.VerifySignature(issuer.SubjectPublicKey()) != nil {
			return errors.New("invalid composite issuer")
		}
		return nil
	}
	if _, err := leaf.Mixed(); err != nil {
		return err
	}
	return composite.CheckMixedIssuer(leaf.RawDER(), chain[0].RawDER(), issuerDERLimits)
}

func (a *Authority) storeMixedChain(prov provisioner.Interface, chain []casapi.X509Certificate) error {
	store, ok := a.db.(interface {
		StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
	})
	if !ok {
		return errors.New("mixed certificate storage unavailable")
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, item := range chain {
		cert, err := x509.ParseCertificate(item.RawDER())
		if err != nil {
			return err
		}
		certs[i] = cert
	}
	return store.StoreCertificateChain(prov, certs...)
}
