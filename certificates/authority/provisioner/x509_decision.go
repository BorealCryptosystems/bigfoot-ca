// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"reflect"
	"slices"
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

func SubjectPolicy(p Interface) *SignaturePolicy {
	switch v := AuthenticatedProvisioner(p).(type) {
	case *ACME:
		if v != nil {
			return v.SignaturePolicy
		}
	case *JWK:
		if v != nil {
			return v.SignaturePolicy
		}
	}
	return nil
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
	if reason := AdapterRestriction(p, r.Issuer, r.Operation); reason != "" {
		return reason
	}
	switch p.(type) {
	case *JWK, *ACME:
		if !AllowsSignatureSubject(p, r.Issuer, r.Subject) {
			return "signature_profile_denied"
		}
	default:
		if !availableSignatureSubject(r.Subject) || capability.IsComposite(r.Subject) {
			return "unsupported_subject_proof"
		}
		if capability.IsSLH(r.Subject) {
			if _, ok := p.(*X5C); !ok {
				return "slh_proof_required"
			}
		}
		if capability.IsMLDSA(r.Issuer) && r.Subject != r.Issuer {
			return "native_issuer_default"
		}
	}
	return ""
}

// AdapterRestriction describes the actual request and response path. All
// native adapters below authenticate a signed PKCS#10 request and return a
// native chain. A composite envelope or SLH holder proof is a separate path.
func AdapterRestriction(p Interface, issuer string, op X509Operation) string {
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
		if v != nil && (capability.IsSLH(issuer) || capability.IsMLDSA(issuer)) {
			return ""
		}
	case *OIDC, *Azure, *AWS, *GCP, *K8sSA, *Nebula:
		if capability.IsMLDSA(issuer) {
			return ""
		}
	case *SCEP:
		return "scep_cms_response_unavailable"
	case *SSHPOP:
		return "ssh_proof_is_not_x509"
	}
	return "unsupported_issuer_proof_or_response"
}
