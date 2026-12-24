// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/x509"
	"fmt"
	"reflect"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

// ConfigurationConflict is safe to report in the offline configuration
// checker. Only a quoted provisioner name and a fixed diagnostic are exposed.
type ConfigurationConflict struct {
	name       string
	reason     string
	Diagnostic *admin.PolicyDiagnostic
}

func policyConflict(p Interface, operation X509Operation, field, profile, code, message string) error {
	return &ConfigurationConflict{
		name:   p.GetName(),
		reason: message,
		Diagnostic: &admin.PolicyDiagnostic{
			Provisioner: p.GetName(),
			Operation:   string(operation),
			Field:       field,
			Profile:     profile,
			Reason:      code,
		},
	}
}

// RenewalOverride returns a copy of the local setting for administrative reads.
// A nil result means that this provisioner inherits the authority setting.
func RenewalOverride(p Interface) *bool {
	settings, _ := subjectSettings(p)
	if settings.claims == nil || settings.claims.DisableRenewal == nil {
		return nil
	}
	return new(*settings.claims.DisableRenewal)
}

// RenewalDisabled uses the same claim resolution as runtime authorization.
func RenewalDisabled(p Interface, op X509Operation, parent Claims) bool {
	if op != RenewX509 && op != RekeyX509 {
		return false
	}
	settings, _ := subjectSettings(p)
	return settings.claims.RenewalDisabled(parent)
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
	return validateSubjectPolicy(p, issuer, Claims{})
}

func validateSubjectPolicy(p Interface, issuer string, parent Claims) error {
	settings, _ := subjectSettings(p)
	policy := settings.policy
	if policy == nil {
		return nil
	}
	if err := policy.Validate(false); err != nil {
		return err
	}
	conflict := func(field, profile, code, reason string) error {
		return policyConflict(p, IssueX509, "signaturePolicy."+field, profile, code, reason)
	}
	for _, raw := range policy.AllowedOperations {
		op := X509Operation(raw)
		if RenewalDisabled(p, op, parent) {
			return policyConflict(p, op, "signaturePolicy.allowedOperations", "", "renewal_disabled", "signaturePolicy.allowedOperations conflicts with claims.disableRenewal")
		}
		if !SupportsOperation(p, op) {
			return policyConflict(p, op, "signaturePolicy.allowedOperations", "", "unsupported_operation", "signaturePolicy.allowedOperations includes an unsupported operation")
		}
	}
	// A revocation decision does not select a subject for new issuance.
	if len(policy.AllowedOperations) == 1 && policy.AllowedOperations[0] == string(RevokeX509) {
		return nil
	}
	for _, subject := range policy.AllowedProfiles {
		if reason := SignatureSubjectRestriction(p, issuer, subject, IssueX509); reason != "" {
			return conflict("allowedProfiles", subject, reason, "signaturePolicy.allowedProfiles: "+reason)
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
		return conflict("allowedExtendedKeyUsages", "", "kem_template_required", "signaturePolicy.allowedExtendedKeyUsages requires an explicit KEM leaf template with an allowed usage")
	}
	if ku != 0 && ku&x509.KeyUsageDigitalSignature == 0 {
		return conflict("allowedKeyUsages", "", "digital_signature_required", "signaturePolicy.allowedKeyUsages excludes digitalSignature required by the default signed leaf template")
	}
	if ku != 0 && ku&x509.KeyUsageKeyEncipherment == 0 && slices.Contains(policy.AllowedProfiles, "RSA") {
		return conflict("allowedKeyUsages", "RSA", "rsa_key_encipherment_required", "signaturePolicy.allowedKeyUsages excludes keyEncipherment required by the default RSA leaf template")
	}
	// The standard, instance identity and administrator templates emit both
	// usages. Only device attestation has a built-in client-only alternative.
	if eku != nil {
		attestation := acme && slices.Contains(ac.EffectiveChallenges(), DEVICE_ATTEST_01)
		if !slices.Contains(eku, x509.ExtKeyUsageClientAuth) || !attestation && !slices.Contains(eku, x509.ExtKeyUsageServerAuth) {
			return conflict("allowedExtendedKeyUsages", "", "default_eku_required", "signaturePolicy.allowedExtendedKeyUsages excludes a required default signed leaf usage")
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
