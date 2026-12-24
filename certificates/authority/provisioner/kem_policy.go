// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/x509"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// KEMEnrollment binds the enrollment method to a direct possession proof.
type KEMEnrollment struct {
	AllowedMethods            []string `json:"allowedMethods"`
	DefaultMethod             string   `json:"defaultMethod"`
	RequireCryptographicProof bool     `json:"requireCryptographicProof"`
}

// KEMPolicy restricts subject keys independently of the configured issuer.
type KEMPolicy struct {
	AllowedProfiles         []string `json:"allowedProfiles"`
	RequireCompositeSubject bool     `json:"requireCompositeSubject"`
	RequireCompositeIssuer  bool     `json:"requireCompositeIssuer"`
	AllowAlgorithmFallback  bool     `json:"allowAlgorithmFallback"`
}

const acmePoPMethod = "acme-pop-01"

// ValidateKEMPolicy rejects partial configurations and unavailable methods
// before serving directory metadata or admitting a new order.
func (p *ACME) ValidateKEMPolicy(compositeIssuer bool) error {
	if p == nil {
		return errors.New("missing ACME provisioner")
	}
	enrollment, policy := p.KEMEnrollment, p.KEMPolicy
	if enrollment == nil && policy == nil {
		return nil
	}
	if enrollment == nil || policy == nil || len(enrollment.AllowedMethods) != 1 ||
		enrollment.AllowedMethods[0] != acmePoPMethod || enrollment.DefaultMethod != acmePoPMethod ||
		!enrollment.RequireCryptographicProof || policy.AllowAlgorithmFallback {
		return errors.New("KEM enrollment requires explicit ACME PoP-01 without fallback")
	}
	if err := p.ValidateSignaturePolicy(); err != nil {
		return err
	}
	if signed := p.SignaturePolicy; signed != nil && signed.AllowedKeyUsages != nil {
		// The same KU ceiling applies to all leaves. KEM leaves can only
		// carry keyEncipherment, independently of signed subject profiles.
		usages, _, err := signed.usages()
		if err != nil {
			return err
		}
		if usages&x509.KeyUsageKeyEncipherment == 0 {
			return policyConflict(p, IssueX509, "signaturePolicy.allowedKeyUsages", "", "kem_key_encipherment_required", "signaturePolicy.allowedKeyUsages must include keyEncipherment for ACME PoP-01")
		}
	}
	if policy.RequireCompositeIssuer && !compositeIssuer {
		return errors.New("KEM policy requires a composite issuer")
	}
	if len(policy.AllowedProfiles) == 0 || len(policy.AllowedProfiles) > len([...]mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024})+len(compositekem.Profiles()) {
		return errors.New("invalid KEM profile count")
	}
	for i, name := range policy.AllowedProfiles {
		profile := mlkem.Profile(name)
		if !profile.Available() || policy.RequireCompositeSubject && !profile.IsComposite() ||
			slices.Contains(policy.AllowedProfiles[:i], name) {
			return errors.New("unavailable, forbidden or duplicate KEM profile")
		}
	}
	return nil
}

// PoPEnabled reports an explicit method selection. Init separately checks
// the active issuer and the service checks its recovery backend.
func (p *ACME) PoPEnabled() bool {
	return p != nil && p.KEMEnrollment != nil && p.ValidateKEMPolicy(true) == nil
}

// AllowsPoPProfile checks the canonical SPKI-derived profile, never a hint.
func (p *ACME) AllowsPoPProfile(profile string) bool {
	return p.PoPEnabled() && slices.Contains(p.KEMPolicy.AllowedProfiles, profile)
}
