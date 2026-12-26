// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// SignaturePolicy restricts the signed subject SPKI without selecting a CA key.
// An explicit list replaces the issuer's defaults, including when it excludes
// the issuer's own profile. It cannot select a different CA.
type SignaturePolicy struct {
	AllowedProfiles          []string `json:"allowedProfiles"`
	AllowedOperations        []string `json:"allowedOperations,omitempty"`
	AllowedExtendedKeyUsages []string `json:"allowedExtendedKeyUsages,omitempty"`
	AllowedKeyUsages         []string `json:"allowedKeyUsages,omitempty"`
	AllowedRSABits           []uint32 `json:"allowedRSABits,omitempty"`
	AllowedECDSACurves       []string `json:"allowedECDSACurves,omitempty"`
}

// Validate checks the entire list, including profiles not requested yet.
func (p *SignaturePolicy) Validate(_ bool) error {
	if p == nil {
		return nil
	}
	if len(p.AllowedProfiles) == 0 || len(p.AllowedProfiles) > len(SignatureProfiles()) {
		return errors.New("signature policy requires a nonempty bounded profile list")
	}
	for i, name := range p.AllowedProfiles {
		if !availableSignatureSubject(name) || slices.Contains(p.AllowedProfiles[:i], name) {
			return errors.New("unknown, unavailable or duplicate signature subject profile")
		}
	}
	return p.validateRestrictions()
}

func availableSignatureSubject(name string) bool {
	switch name {
	case "RSA", "ECDSA", "Ed25519":
		return true
	}
	if capability.IsMLDSA(name) {
		return mldsa.Supported
	}
	if capability.IsSLH(name) {
		return true
	}
	profile, err := composite.ProfileFromName(name)
	return err == nil && profile.Available()
}

// AllowsSignatureSubject binds the verified SPKI to an authenticated adapter.
// The caller still enforces proof, provider and transport restrictions.
func AllowsSignatureSubject(prov Interface, issuer, subject string) bool {
	return SignatureSubjectRestriction(prov, issuer, subject, IssueX509) == ""
}

// AllowsSignatureSubjectSelection checks only subject selection under the
// current policy and issuer-derived defaults. It grants no operation or proof
// capability. Recovery may use it for an already-issued result without
// requiring permission to produce another certificate.
func AllowsSignatureSubjectSelection(prov Interface, issuer, subject string) bool {
	return signatureSelectionRestriction(AuthenticatedProvisioner(prov), issuer, subject) == ""
}

// Selection is separate from adapter proof support. Only an absent policy
// activates issuer-derived defaults. An explicit grant never adds the issuer.
func signatureSelectionRestriction(prov Interface, issuer, subject string) string {
	const denied = "signature_profile_denied"
	if issuer == "" {
		issuer = "classic"
	}
	if issuer != "classic" && !availableSignatureSubject(issuer) || !availableSignatureSubject(subject) {
		return denied
	}
	if policy := SubjectPolicy(prov); policy != nil {
		if policy.Validate(false) != nil || !slices.Contains(policy.AllowedProfiles, subject) {
			return denied
		}
		return ""
	}
	if issuer == subject {
		return ""
	}
	_, acme := prov.(*ACME)
	if acme && (capability.IsSLH(issuer) || capability.IsSLH(subject)) || capability.IsComposite(issuer) || capability.IsComposite(subject) {
		return denied
	}
	if capability.IsMLDSA(issuer) {
		_, jwk := prov.(*JWK)
		if !jwk && !acme {
			return "native_issuer_default"
		}
		if jwk && capability.IsSLH(subject) {
			return ""
		}
		return denied
	}
	return ""
}

// Allows must be called with the profile derived from the verified request
// or from the existing certificate for renewal.
func (p *SignaturePolicy) Allows(issuer, subject composite.Profile) bool {
	if !issuer.Available() || !subject.Available() || p.Validate(true) != nil {
		return false
	}
	if p == nil {
		return issuer == subject
	}
	name, err := subject.Name()
	return err == nil && slices.Contains(p.AllowedProfiles, name)
}

// AllowsCompositeSubject fails closed for every unintegrated provisioner.
func AllowsCompositeSubject(prov Interface, issuer, subject composite.Profile) bool {
	switch p := prov.(type) {
	case *JWK:
		return p != nil && p.SignaturePolicy.Allows(issuer, subject)
	case *ACME:
		return p != nil && p.SignaturePolicy.Allows(issuer, subject)
	default:
		return false
	}
}
