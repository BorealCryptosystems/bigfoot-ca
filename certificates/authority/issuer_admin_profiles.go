// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// ACMEProfileWarning identifies a new-issuance row whose signature subject
// selection conflicts with the current provisioner. This diagnostic grants
// nothing and does not reinterpret orders accepted under an earlier revision.
type ACMEProfileWarning struct {
	Scope  decision.Scope `json:"scope"`
	Reason string         `json:"reason"`
}

func acmeProfileWarnings(p *provisioner.ACME, view *RevisionView, policies map[decision.Scope]decision.Policy) []ACMEProfileWarning {
	var warnings []ACMEProfileWarning
	states := make(map[uuid.UUID]decision.IssuerState, len(view.Issuers))
	for _, issuer := range view.Issuers {
		states[issuer.Generation] = issuer.State
	}
	bindings := make(map[string]uuid.UUID)
	for _, binding := range view.Bindings {
		if binding.Protocol == registry.ACME && binding.Provisioner == p.GetID() {
			bindings[binding.EffectivePopulation()] = binding.Fixed
		}
	}
	bound := make(map[decision.Scope]bool)
	for _, public := range view.Policies {
		scope := public.Scope
		if scope.Protocol != decision.ACME || scope.Provisioner != p.GetID() ||
			!scope.Subject.Algorithm.ValidSigner() || bound[scope] {
			continue
		}
		row, present := policies[scope]
		if !present || bindings[scope.Population] != scope.Generation {
			continue
		}
		// Evaluate the original policy, not its redacted public projection:
		// exception approval fields are deliberately absent from that projection.
		// Evaluate only the proposed policy's permission for a hypothetical new
		// valid order. No authentication, proof, receipt or signing is performed.
		request := decision.Request{
			Scope: scope, Proof: decision.OrderAndCSR, Account: "preview",
			Authorized: true, State: states[scope.Generation],
			SigningReady: true, LeafReady: true, SignerKey: decision.Clear,
			Key: decision.Clear, Now: time.Now().UTC(),
		}
		if !decision.Evaluate(request, row).Allowed() {
			continue
		}
		bound[scope] = true
		subject := scope.Subject.Algorithm
		if !p.SignaturePolicy.AllowsOperation(provisioner.IssueX509) ||
			!provisioner.AllowsSignatureSubjectSelection(p, scope.Signer.Name, subject.Name) ||
			p.SignaturePolicy.CheckKeyParameters(subject.Name, subject.Bits, subject.Curve) != nil {
			warnings = append(warnings, ACMEProfileWarning{Scope: scope, Reason: "signature_profile_denied"})
		}
	}
	return warnings
}
