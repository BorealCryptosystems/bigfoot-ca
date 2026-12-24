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

// AllowsSignatureSubject binds the verified SPKI to a JWK or ACME policy.
// The caller still enforces proof, provider and transport restrictions.
func AllowsSignatureSubject(prov Interface, issuer, subject string) bool {
	var policy *SignaturePolicy
	switch p := prov.(type) {
	case *JWK:
		if p == nil {
			return false
		}
		policy = p.SignaturePolicy
	case *ACME:
		if p == nil {
			return false
		}
		policy = p.SignaturePolicy
	default:
		return false
	}
	if issuer == "" {
		issuer = "classic"
	}
	if issuer != "classic" && !(capability.IsSLH(issuer) || capability.IsMLDSA(issuer) || capability.IsComposite(issuer)) {
		return false
	}
	if issuer != "classic" && !availableSignatureSubject(issuer) || !availableSignatureSubject(subject) {
		return false
	}
	if policy != nil {
		return policy.Validate(false) == nil && slices.Contains(policy.AllowedProfiles, subject)
	}
	// Without an explicit list, a signed ACME order involving SLH
	// requires the same SLH profile in both roles, including Pure/Hash.
	if _, acme := prov.(*ACME); acme && (capability.IsSLH(issuer) || capability.IsSLH(subject)) {
		return issuer == subject
	}
	if capability.IsComposite(issuer) || capability.IsComposite(subject) {
		return issuer == subject
	}
	if capability.IsMLDSA(issuer) {
		return issuer == subject || capability.IsSLH(subject)
	}
	return true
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
