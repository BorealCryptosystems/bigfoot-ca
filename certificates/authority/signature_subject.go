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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Explicit policies select subjects within each adapter’s proof capabilities. SLH
// admits an active X5C provisioner after its dedicated proof check. A key
// validator alone never grants another provisioner access to SLH issuance.
// Other native renewals keep their existing authorization rules.
func (a *Authority) authorizeSignatureSubject(issuer string, pub crypto.PublicKey, prov provisioner.Interface) error {
	if issuer == "" {
		issuer = "classic"
	}
	prov = provisioner.AuthenticatedProvisioner(prov)
	_, slhSubject := pub.(*slhdsa.PublicKey)
	switch prov.(type) {
	case *provisioner.JWK, *provisioner.ACME:
		// Check the configured instance and its active subject policy below.
	default:
		if !slhSubject && !capability.IsSLH(issuer) && !hasSubjectPolicy(prov) {
			return nil
		}
		if (slhSubject || capability.IsSLH(issuer)) && !a.activeSLHHolder(issuer, prov) {
			return &capability.Error{Code: capability.NotIntegratedCode,
				Reason: "SLH signature subject is unavailable for this provisioner"}
		}
		if !hasSubjectPolicy(prov) {
			_, err := provisioner.SignatureSubjectName(pub)
			return err
		}
	}
	subject, err := provisioner.SignatureSubjectName(pub)
	if err != nil || !a.permitsSignatureSubject(prov, issuer, subject) {
		return &capability.Error{Code: capability.InvalidProfileCode,
			Reason: "signature subject profile is not authorized"}
	}
	return nil
}

// activeSLHHolder checks the concrete holder for a direct SLH operation.
// ACME authorizes issuance through an order, never a holder renewal.
// ML-DSA and composite issuers require explicit X5C selection of the SLH
// subject and activation of the versioned proof protocol.
func (a *Authority) activeSLHHolder(issuer string, prov provisioner.Interface) bool {
	if a == nil {
		return false
	}
	switch p := prov.(type) {
	case *provisioner.JWK:
		if p == nil || p.Key == nil {
			return false
		}
	case *provisioner.X5C:
		if p == nil {
			return false
		}
		if capability.IsMLDSA(issuer) || capability.IsComposite(issuer) {
			if p.SignaturePolicy == nil || a.config == nil || !a.config.SLHProofActive() {
				return false
			}
		} else if issuer != "" && issuer != "classic" && !capability.IsSLH(issuer) {
			return false
		}
	default:
		return false
	}
	a.adminMutex.RLock()
	defer a.adminMutex.RUnlock()
	if a.provisioners == nil {
		return false
	}
	active, ok := a.provisioners.Load(prov.GetID())
	return ok && active == prov
}

// ValidateSignedSubject checks native CSRs under classical and ML-DSA
// issuers before the local or SQL ACME reservation. SLH and composite
// requests use their own ACME routing and signer policy checks.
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
	return provisioner.SubjectPolicy(prov) != nil
}

func matchesSignedSubjectKey(public crypto.PublicKey, spki []byte) bool {
	if _, err := provisioner.SignatureSubjectName(public); err != nil {
		return false
	}
	if key, ok := public.(*composite.PublicKey); ok {
		encoded, err := composite.MarshalSubjectPublicKeyInfo(key, issuerDERLimits)
		return err == nil && bytes.Equal(encoded, spki)
	}
	if key, ok := public.(*slhdsa.PublicKey); ok {
		encoded, err := slhdsa.MarshalSPKI(key)
		return err == nil && bytes.Equal(encoded, spki)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	return err == nil && bytes.Equal(encoded, spki)
}
