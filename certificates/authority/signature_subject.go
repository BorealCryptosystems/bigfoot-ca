// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Authorize only the key that will be certified. Other provisioner types
// retain their own restrictions, checked separately by the authority.
func (a *Authority) authorizeSignatureSubject(issuer string, pub crypto.PublicKey, prov provisioner.Interface) error {
	if issuer == "" {
		issuer = "classic"
	}
	switch p := prov.(type) {
	case *provisioner.JWK:
		if p == nil {
			return unsupportedMLDSAProvisioner()
		}
	case *provisioner.ACME:
		if p == nil {
			return unsupportedMLDSAProvisioner()
		}
	default:
		return nil
	}
	subject, err := provisioner.SignatureSubjectName(pub)
	if err != nil || !a.permitsSignatureSubject(prov, issuer, subject) {
		return &capability.Error{Code: capability.InvalidProfileCode,
			Reason: "signature subject profile is not authorized"}
	}
	return nil
}

// ValidateSignedSubject applies the same policy before a local or SQL
// reservation as at signing. ValidateCSRProfile retains the default policy
// for callers with no explicit subject authorization.
func (p *PreparedPreauthorizedSign) ValidateSignedSubject(csr *x509.CertificateRequest,
	opts ...provisioner.SignOption) error {
	if p == nil || p.authority == nil || p.authority.config == nil ||
		p.authority.config.AuthorityConfig == nil {
		return errors.New("preauthorized authority configuration is absent")
	}
	return p.authority.validateNativeCSR(p.authority.config.AuthorityConfig.X509Profile, csr, opts...)
}

func (a *Authority) validateNativeCSR(issuer string, csr *x509.CertificateRequest, opts ...provisioner.SignOption) error {
	if csr == nil || issuer != "" && issuer != "classic" && !capability.IsMLDSA(issuer) {
		return validateCSRProfile(issuer, csr)
	}
	var selected provisioner.Interface
	for _, opt := range opts {
		if p, ok := opt.(provisioner.Interface); ok {
			if selected != nil {
				return &capability.Error{Code: capability.NotIntegratedCode,
					Reason: "multiple signing provisioners"}
			}
			selected = p
		}
	}
	if !hasSubjectPolicy(selected) {
		return validateCSRProfile(issuer, csr)
	}
	// A configured policy replaces the default, including the issuer's own
	// subject profile. The proof algorithm must still match the CSR key.
	if err := a.authorizeSignatureSubject(issuer, csr.PublicKey, selected); err != nil {
		return err
	}
	subject, err := provisioner.SignatureSubjectName(csr.PublicKey)
	if err != nil {
		return err
	}
	if capability.IsMLDSA(subject) {
		return validateCSRProfile(subject, csr)
	}
	return nil
}

func hasSubjectPolicy(prov provisioner.Interface) bool {
	switch p := prov.(type) {
	case *provisioner.ACME:
		return p != nil && p.SignaturePolicy != nil
	case *provisioner.JWK:
		return p != nil && p.SignaturePolicy != nil
	default:
		return false
	}
}

func matchesSignedSubjectKey(public crypto.PublicKey, spki []byte) bool {
	if _, err := provisioner.SignatureSubjectName(public); err != nil {
		return false
	}
	if key, ok := public.(*slhdsa.PublicKey); ok {
		encoded, err := slhdsa.MarshalSPKI(key)
		return err == nil && bytes.Equal(encoded, spki)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	return err == nil && bytes.Equal(encoded, spki)
}
