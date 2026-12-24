// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/x509"
	"fmt"
	"reflect"
	"slices"
)

// ConfigurationConflict is safe to report in the offline configuration
// checker. Only a quoted provisioner name and a fixed diagnostic are exposed.
type ConfigurationConflict struct {
	name   string
	reason string
}

func (e *ConfigurationConflict) Error() string {
	return fmt.Sprintf("provisioner %q: %s", e.name, e.reason)
}

// ValidateIdentities checks file identities without activating provisioners.
// The live collection indexes the final identities again at activation.
func (list List) ValidateIdentities() error {
	index := NewCollection(Audiences{})
	for _, p := range list {
		if p == nil || reflect.ValueOf(p).Kind() == reflect.Pointer && reflect.ValueOf(p).IsNil() {
			return &ConfigurationConflict{reason: "missing provisioner"}
		}
		if jwk, ok := p.(*JWK); ok && jwk.Key == nil {
			return &ConfigurationConflict{name: jwk.Name, reason: "JWK requires a public key"}
		}
		if err := index.indexIdentity(p); err != nil {
			return &ConfigurationConflict{name: p.GetName(), reason: err.Error()}
		}
	}
	return nil
}

// ValidateSubjectPolicy rejects impossible combinations before enabling an
// adapter. Custom templates may depend on verified request data, so their
// output is checked after rendering instead of guessing it here.
func ValidateSubjectPolicy(p Interface, issuer string) error {
	settings, _ := subjectSettings(p)
	policy := settings.policy
	if policy == nil {
		return nil
	}
	if err := policy.Validate(false); err != nil {
		return err
	}
	conflict := func(reason string) error { return &ConfigurationConflict{name: p.GetName(), reason: reason} }
	for _, raw := range policy.AllowedOperations {
		op := X509Operation(raw)
		if (op == RenewX509 || op == RekeyX509) && settings.claims != nil && settings.claims.DisableRenewal != nil && *settings.claims.DisableRenewal {
			return conflict("signaturePolicy.allowedOperations conflicts with claims.disableRenewal")
		}
		if !SupportsOperation(p, op) {
			return conflict("signaturePolicy.allowedOperations includes an unsupported operation")
		}
	}
	// A revocation decision does not select a subject for new issuance.
	if len(policy.AllowedOperations) == 1 && policy.AllowedOperations[0] == string(RevokeX509) {
		return nil
	}
	for _, subject := range policy.AllowedProfiles {
		if reason := SignatureSubjectRestriction(p, issuer, subject, IssueX509); reason != "" {
			return conflict("signaturePolicy.allowedProfiles: " + reason)
		}
	}
	ac, acme := p.(*ACME)
	if acme {
		if err := ac.ValidateSignaturePolicy(); err != nil {
			return err
		}
	}
	if !policy.AllowsOperation(IssueX509) || settings.options.GetX509Options().HasTemplate() {
		return nil
	}
	ku, eku, err := policy.usages()
	if err != nil {
		return err
	}
	if acme && ac.KEMEnrollment != nil && eku != nil {
		return conflict("signaturePolicy.allowedExtendedKeyUsages requires an explicit KEM leaf template with an allowed usage")
	}
	if ku != 0 && ku&x509.KeyUsageDigitalSignature == 0 {
		return conflict("signaturePolicy.allowedKeyUsages excludes digitalSignature required by the default signed leaf template")
	}
	if ku != 0 && ku&x509.KeyUsageKeyEncipherment == 0 && len(policy.AllowedProfiles) == 1 && policy.AllowedProfiles[0] == "RSA" {
		return conflict("signaturePolicy.allowedKeyUsages excludes keyEncipherment required by the default RSA leaf template")
	}
	// The standard, instance identity and administrator templates emit both
	// usages. Only device attestation has a built-in client-only alternative.
	if eku != nil {
		attestation := acme && slices.Contains(ac.EffectiveChallenges(), DEVICE_ATTEST_01)
		if !slices.Contains(eku, x509.ExtKeyUsageClientAuth) || !attestation && !slices.Contains(eku, x509.ExtKeyUsageServerAuth) {
			return conflict("signaturePolicy.allowedExtendedKeyUsages excludes a required default signed leaf usage")
		}
	}

	return nil
}

// SupportsOperation reports an adapter's protocol-level authorization
// methods. The caller must additionally check claims and the active role.
func SupportsOperation(p Interface, op X509Operation) bool {
	p = AuthenticatedProvisioner(p)
	if _, _, ok := SignedSubjectSettings(p); !ok {
		return false
	}
	switch p.(type) {
	case *ACME:
		return op == IssueX509 || op == RevokeX509
	case *AWS, *Azure, *GCP, *Nebula:
		return op == IssueX509 || op == RenewX509 || op == RekeyX509
	case *SCEP:
		return op == IssueX509
	default:
		return op == IssueX509 || op == RenewX509 || op == RekeyX509 || op == RevokeX509
	}
}
