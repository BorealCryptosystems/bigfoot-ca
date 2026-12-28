// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"errors"
	"reflect"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// X509Operation is the effect proven by the request. An ACME order is
// always issue, even if a client describes it locally as a replacement.
type X509Operation string

const (
	IssueX509  X509Operation = "issue"
	RenewX509  X509Operation = "renew"
	RekeyX509  X509Operation = "rekey"
	RevokeX509 X509Operation = "revoke"
)

// AuthenticatedProvisioner only removes the package's own RA metadata.
// A caller-defined wrapper never inherits a provisioner's privileges.
func AuthenticatedProvisioner(p Interface) Interface {
	if ra, ok := p.(*raProvisioner); ok && ra != nil {
		return ra.Interface
	}
	return p
}

// SignedSubjectSettings deliberately uses concrete adapters. A wrapper
// implementing Interface cannot inherit the caller's proof capabilities.
func SignedSubjectSettings(p Interface) (*SignaturePolicy, string, bool) {
	controls, ok := subjectSettings(p)
	return controls.policy, controls.revision, ok
}

type subjectControls struct {
	policy   *SignaturePolicy
	revision string
	options  *Options
	claims   *Claims
}

func subjectSettings(p Interface) (subjectControls, bool) {
	switch v := AuthenticatedProvisioner(p).(type) {
	case *JWK:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *ACME:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.KEMRevision, options: v.Options, claims: v.Claims}, true
		}
	case *X5C:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *K8sSA:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *OIDC:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *AWS:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *GCP:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *Azure:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *Nebula:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	case *SCEP:
		if v != nil {
			return subjectControls{policy: v.SignaturePolicy, revision: v.PolicyRevision, options: v.Options, claims: v.Claims}, true
		}
	}
	return subjectControls{}, false
}

func SubjectPolicy(p Interface) *SignaturePolicy {
	policy, _, _ := SignedSubjectSettings(p)
	return policy
}

func (p *SignaturePolicy) AllowsOperation(op X509Operation) bool {
	switch op {
	case IssueX509, RenewX509, RekeyX509, RevokeX509:
		return p == nil || p.Validate(false) == nil && (p.AllowedOperations == nil || slices.Contains(p.AllowedOperations, string(op)))
	default:
		return false
	}
}

func (p *ACME) ValidateSignaturePolicy() error {
	if p == nil {
		return errors.New("missing ACME provisioner")
	}
	if err := p.SignaturePolicy.Validate(false); err != nil {
		return err
	}
	if policy := p.SignaturePolicy; policy != nil {
		for _, op := range policy.AllowedOperations {
			if op != "issue" && op != "revoke" {
				return errors.New("ACME orders prove issue, not renewal or rekey")
			}
		}
		if p.KEMEnrollment != nil && !policy.AllowsOperation(IssueX509) {
			return errors.New("KEM enrollment requires issue")
		}
	}
	return nil
}

// Proof names the verified authorization path, independent of the subject
// key algorithm. It is supplied by the adapter, never by the client.
type Proof string

const (
	SignedRequest        Proof = "signed-request"
	AuthorizedOrder      Proof = "acme-order"
	KEMPossession        Proof = "acme-pop-01"
	HeldCertificate      Proof = "certificate-holder"
	AuthorizedRevocation Proof = "authorized-revocation"
)

// X509RequestDecision takes facts established at the trust boundary. The
// caller verifies the credential, active instance and key before invoking it.
type X509RequestDecision struct {
	Provisioner                                      Interface
	Operation                                        X509Operation
	Proof                                            Proof
	Issuer, Subject                                  string
	RevocationOnly                                   bool
	Active, ProviderReady, EngineReady, StorageReady bool
}

// ResolveX509 returns an empty reason on success and a stable reason on
// refusal. It has no access to configuration files, keys, network or storage.
func ResolveX509(r X509RequestDecision) string {
	return ResolveX509WithClaims(r, Claims{})
}

// ResolveX509WithClaims applies the authority claims as well as the verified
// request facts. A valid holder proof does not grant a disabled operation.
func ResolveX509WithClaims(r X509RequestDecision, parent Claims) string {
	p := AuthenticatedProvisioner(r.Provisioner)
	if !r.Active || p == nil || reflect.ValueOf(p).Kind() != reflect.Pointer || reflect.ValueOf(p).IsNil() {
		return "inactive_provisioner"
	}
	if !r.StorageReady {
		return "storage_unavailable"
	}
	if !SubjectPolicy(p).AllowsOperation(r.Operation) {
		return "operation_denied"
	}
	if RenewalDisabled(p, r.Operation, parent) {
		return "renewal_disabled"
	}
	if r.Operation == RevokeX509 {
		if r.Proof != AuthorizedRevocation {
			return "revocation_proof_required"
		}
		return ""
	}
	if r.RevocationOnly {
		return "revocation_only"
	}
	if !r.ProviderReady {
		return "issuer_unavailable"
	}
	if !r.EngineReady {
		return "engine_unavailable"
	}
	ac, order := p.(*ACME)
	if r.Operation == IssueX509 {
		if r.Proof == KEMPossession {
			if !order || ac == nil || ac.ValidateKEMPolicy(capability.IsComposite(r.Issuer)) != nil || !ac.AllowsPoPProfile(r.Subject) {
				return "kem_proof_or_profile_denied"
			}
			return ""
		}
		if order && r.Proof != AuthorizedOrder || !order && r.Proof != SignedRequest {
			return "issuance_proof_required"
		}
	} else if r.Proof != HeldCertificate || order && SubjectPolicy(p) != nil && SubjectPolicy(p).AllowedOperations != nil {
		return "holder_proof_required"
	}
	return SignatureSubjectRestriction(p, r.Issuer, r.Subject, r.Operation)
}

// SignatureSubjectRestriction reports the static intersection between the
// signed-request adapter, subject and issuer. It never authenticates a caller.
func SignatureSubjectRestriction(p Interface, issuer, subject string, op X509Operation) string {
	p = AuthenticatedProvisioner(p)
	if reason := AdapterRestriction(p, issuer, op); reason != "" {
		return reason
	}
	if _, _, ok := SignedSubjectSettings(p); !ok {
		return "unsupported_subject_proof"
	}
	switch p.(type) {
	case *JWK, *ACME:
	default:
		if reason := nativeSubjectRestriction(p, subject); reason != "" {
			return reason
		}
	}
	return signatureSelectionRestriction(p, issuer, subject)
}

func nativeSubjectRestriction(p Interface, subject string) string {
	if !availableSignatureSubject(subject) || capability.IsComposite(subject) {
		return "unsupported_subject_proof"
	}
	if capability.IsSLH(subject) {
		if _, ok := p.(*X5C); !ok {
			return "slh_proof_required"
		}
	}
	return ""
}

// AdapterRestriction describes the actual request and response path. All
// native adapters below authenticate a signed PKCS#10 request and return a
// native chain. A composite envelope or SLH holder proof is a separate path.
func AdapterRestriction(p Interface, issuer string, op X509Operation) string {
	if _, ok := AuthenticatedProvisioner(p).(*SSHPOP); ok {
		return "ssh_proof_is_not_x509"
	}
	if issuer == "" || issuer == "classic" {
		return ""
	}
	if !capability.IsMLDSA(issuer) && !capability.IsSLH(issuer) && !capability.IsComposite(issuer) {
		return "unknown_issuer"
	}
	switch v := AuthenticatedProvisioner(p).(type) {
	case *JWK:
		if v != nil {
			return ""
		}
	case *ACME:
		if v != nil && op == IssueX509 {
			return ""
		}
		return "acme_order_required"
	case *X5C:
		if v != nil && (capability.IsSLH(issuer) || capability.IsMLDSA(issuer) || capability.IsComposite(issuer)) {
			return ""
		}
	case *OIDC, *Azure, *AWS, *GCP, *K8sSA, *Nebula:
		if capability.IsMLDSA(issuer) {
			return ""
		}
	case *SCEP:
		return "scep_cms_response_unavailable"

	}
	return "unsupported_issuer_proof_or_response"
}

// ValidateAdapterSettings checks the route needed for a configured subject.
// A normal X5C bearer token cannot substitute for the signed SLH envelope.
func ValidateAdapterSettings(p Interface, issuer string, slhProofActive bool) error {
	return Config{X509Profile: issuer, SLHProofActive: slhProofActive}.ValidateAdapterSettings(p)
}

// ValidateAdapterSettings validates policy with the authority claims already
// resolved. Use the same decision for files, initialization and admin writes.
func (c Config) ValidateAdapterSettings(p Interface) error {
	if err := validateSubjectPolicy(p, c.X509Profile, c.Claims); err != nil {
		return err
	}
	x5c, ok := p.(*X5C)
	if !ok || x5c == nil || x5c.SignaturePolicy == nil || c.SLHProofActive {
		return nil
	}
	policy := x5c.SignaturePolicy
	if len(policy.AllowedOperations) == 1 && policy.AllowedOperations[0] == string(RevokeX509) {
		return nil
	}
	if slices.ContainsFunc(policy.AllowedProfiles, capability.IsSLH) {
		return policyConflict(x5c, IssueX509, "authority.slhProof.enabled", "", "slh_proof_required", "signaturePolicy requires authority.slhProof.enabled for X5C SLH subjects")
	}
	return nil
}
