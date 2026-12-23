// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// SignaturePolicy restricts the signed subject SPKI without selecting a CA key.
// An omitted policy retains just the issuer's profile. An explicit policy
// replaces that default, including when it excludes the issuer's own profile.
type SignaturePolicy struct {
	AllowedProfiles []string `json:"allowedProfiles"`
}

// Validate checks the entire list, including profiles not requested yet.
func (p *SignaturePolicy) Validate(compositeIssuer bool) error {
	if p == nil {
		return nil
	}
	if !compositeIssuer || len(p.AllowedProfiles) == 0 || len(p.AllowedProfiles) > len(composite.Profiles()) {
		return errors.New("signature policy requires a composite issuer and a nonempty bounded profile list")
	}
	for i, name := range p.AllowedProfiles {
		profile, err := composite.ProfileFromName(name)
		if err != nil || !profile.Available() || slices.Contains(p.AllowedProfiles[:i], name) {
			return errors.New("unknown, unavailable or duplicate signature subject profile")
		}
	}
	return nil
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
