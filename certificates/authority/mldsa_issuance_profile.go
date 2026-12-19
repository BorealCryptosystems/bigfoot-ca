// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/x509"
	"errors"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// validateMLDSAIssuanceTemplate binds the final policy-approved template to
// the verified CSR immediately before an issuer can sign it.
func validateMLDSAIssuanceTemplate(profile string, csr *x509.CertificateRequest,
	template *x509.Certificate) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if csr == nil || template == nil || len(csr.RawSubjectPublicKeyInfo) == 0 ||
		template.PublicKeyAlgorithm != x509.MLDSA ||
		template.IsCA || template.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		template.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		(template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm &&
			template.SignatureAlgorithm.String() != profile) {
		return errors.New("ML-DSA certificate template does not match X.509 profile")
	}
	publicKey, ok := template.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters().String() != profile {
		return errors.New("ML-DSA certificate template key does not match X.509 profile")
	}
	encodedKey, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil || !bytes.Equal(encodedKey, csr.RawSubjectPublicKeyInfo) {
		return errors.New("ML-DSA certificate template key does not match request")
	}
	return nil
}

// validateMLDSAIssuanceResponse rejects a substituted CAS result before it is
// registered or returned. The root remains a separately distributed trust
// anchor; the response must include the configured intermediate issuer.
func (a *Authority) validateMLDSAIssuanceResponse(profile string,
	csr *x509.CertificateRequest, response *casapi.CreateCertificateResponse) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if csr == nil || len(csr.RawSubjectPublicKeyInfo) == 0 ||
		response == nil || response.Certificate == nil ||
		len(response.CertificateChain) == 0 ||
		len(response.CertificateChain) != len(a.intermediateX509Certs) ||
		len(a.rootX509Certs) == 0 {
		return errors.New("ML-DSA certificate or issuer is absent")
	}
	for index, configured := range a.intermediateX509Certs {
		returned := response.CertificateChain[index]
		if configured == nil || returned == nil || len(configured.Raw) == 0 ||
			!bytes.Equal(returned.Raw, configured.Raw) ||
			validateIssuerCertificateProfile(profile, configured) != nil {
			return errors.New("ML-DSA certificate chain does not match configured issuers")
		}
		if index+1 < len(a.intermediateX509Certs) &&
			configured.CheckSignatureFrom(a.intermediateX509Certs[index+1]) != nil {
			return errors.New("ML-DSA certificate chain signature is invalid")
		}
	}
	last := a.intermediateX509Certs[len(a.intermediateX509Certs)-1]
	trusted := false
	for _, root := range a.rootX509Certs {
		if root != nil && validateIssuerCertificateProfile(profile, root) == nil &&
			root.CheckSignatureFrom(root) == nil &&
			last.CheckSignatureFrom(root) == nil {
			trusted = true
			break
		}
	}
	if !trusted {
		return errors.New("ML-DSA certificate chain has no configured root")
	}
	issuer := a.intermediateX509Certs[0]
	certificate, err := x509.ParseCertificate(response.Certificate.Raw)
	if err != nil {
		return errors.New("ML-DSA certificate DER is invalid")
	}
	publicKey, ok := certificate.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters().String() != profile ||
		certificate.SignatureAlgorithm.String() != profile ||
		certificate.PublicKeyAlgorithm != x509.MLDSA ||
		certificate.IsCA || certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		certificate.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		!bytes.Equal(certificate.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		!bytes.Equal(certificate.RawIssuer, issuer.RawSubject) ||
		certificate.CheckSignatureFrom(issuer) != nil {
		return errors.New("ML-DSA certificate does not match request or issuer")
	}
	response.Certificate = certificate
	response.CertificateChain = append([]*x509.Certificate(nil), a.intermediateX509Certs...)
	return nil
}
