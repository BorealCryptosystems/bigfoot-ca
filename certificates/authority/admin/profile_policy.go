// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"strconv"

	"github.com/smallstep/linkedca"
)

// All settings live in the concrete details message, the portion persisted
// by the administration store. SSHPOP has no X.509 policy fields.
type signatureFields struct {
	policy   **linkedca.SignaturePolicy
	revision *string
	disable  *bool
	kind     linkedca.Provisioner_Type
}

func signatureFieldsFor(p *linkedca.Provisioner) signatureFields {
	d := p.GetDetails()
	if v := d.GetACME(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.KemRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_ACME}
	}
	if v := d.GetJWK(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_JWK}
	}
	if v := d.GetX5C(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_X5C}
	}
	if v := d.GetK8SSA(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_K8SSA}
	}
	if v := d.GetOIDC(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_OIDC}
	}
	if v := d.GetAWS(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_AWS}
	}
	if v := d.GetGCP(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_GCP}
	}
	if v := d.GetAzure(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_AZURE}
	}
	if v := d.GetNebula(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_NEBULA}
	}
	if v := d.GetSCEP(); v != nil {
		return signatureFields{&v.SignaturePolicy, &v.PolicyRevision, &v.DisableSignaturePolicy, linkedca.Provisioner_SCEP}
	}
	return signatureFields{}
}

// SupportsSignaturePolicy requires the declared adapter to match its
// details. A malformed request cannot opt into a different proof path.
func SupportsSignaturePolicy(p *linkedca.Provisioner) bool {
	f := signatureFieldsFor(p)
	return f.policy != nil && f.kind == p.GetType()
}

func SignaturePolicy(p *linkedca.Provisioner) *linkedca.SignaturePolicy {
	if f := signatureFieldsFor(p); f.policy != nil {
		return *f.policy
	}
	return nil
}

func DisablesSignaturePolicy(p *linkedca.Provisioner) bool {
	f := signatureFieldsFor(p)
	return f.disable != nil && *f.disable
}

// SetSignaturePolicy records an explicit request without changing the
// expected administration revision. Validation precedes persistence.
func SetSignaturePolicy(p *linkedca.Provisioner, policy *linkedca.SignaturePolicy, disable bool) error {
	f := signatureFieldsFor(p)
	if f.policy == nil || f.kind != p.GetType() || disable != (policy == nil) {
		return NewError(ErrorBadRequestType, "invalid X.509 policy request")
	}
	*f.policy = policy
	*f.disable = disable
	return nil
}

// SetProfileReceipt consumes write-only actions after validation.
func SetProfileReceipt(p *linkedca.Provisioner, revision string) error {
	f := signatureFieldsFor(p)
	if f.policy == nil || f.kind != p.GetType() || revision == "" {
		return NewError(ErrorBadRequestType, "unsupported provisioner profile controls")
	}
	if ac := p.GetDetails().GetACME(); ac != nil {
		ac.DisableKem = false
	}
	*f.disable = false
	*f.revision = revision
	return nil
}

// ProfileRevision is a public conditional-write token, never an authorization.
func ProfileRevision(p *linkedca.Provisioner) string {
	if f := signatureFieldsFor(p); f.revision != nil {
		return *f.revision
	}
	return ""
}

// A disabled policy retains its revision, so an old unversioned write
// cannot silently restore privileges.
func HasProfileControls(p *linkedca.Provisioner) bool {
	ac := p.GetDetails().GetACME()
	return ProfileRevision(p) != "" || ac.GetKemPolicy() != nil || ac.GetKemEnrollment() != nil ||
		ac.GetDisableKem() || ac.GetPublicDnsOnly() || ac.GetReplacementIdentifierPolicy() != "" || SignaturePolicy(p) != nil || DisablesSignaturePolicy(p)
}

// SharedSignatureProfile admits only a positive signature restriction.
// KEM, replacement, scoped name and EAB controls use separate write protocols.
func SharedSignatureProfile(p *linkedca.Provisioner) bool {
	ac := p.GetDetails().GetACME()
	return SupportsSignaturePolicy(p) && SignaturePolicy(p) != nil && !DisablesSignaturePolicy(p) &&
		p.Policy == nil && ac.GetKemPolicy() == nil && ac.GetKemEnrollment() == nil && !ac.GetDisableKem() &&
		!ac.GetPublicDnsOnly() && ac.GetReplacementIdentifierPolicy() == "" && !ac.GetRequireEab()
}

// CheckProfileAdmin protects writes to the allowed subject and proof profiles.
func CheckProfileAdmin(ctx context.Context) error {
	actor, ok := linkedca.AdminFromContext(ctx)
	if !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
		return NewError(ErrorUnauthorizedType, "profile changes require a super administrator")
	}
	return nil
}

type profileDeleteKey struct{}

// WithProfileDeleteMatch forwards the exact strong If-Match value to the writer.
func WithProfileDeleteMatch(ctx context.Context, header string) context.Context {
	return context.WithValue(ctx, profileDeleteKey{}, header)
}

// CheckProfileDelete runs before removing related admins and again before CAS.
func CheckProfileDelete(ctx context.Context, revision string) error {
	header, _ := ctx.Value(profileDeleteKey{}).(string)
	if revision == "" && header == "" {
		return nil
	}
	if revision == "" || header != strconv.Quote(revision) {
		return NewError(ErrorConflictType, "current provisioner revision required")
	}
	return CheckProfileAdmin(ctx)
}
