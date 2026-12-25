// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// IssuerPolicies is a complete, ordered set of locally approved rows.
// The digest in the prepared proposal binds the rows, their order and the
// CRL lifetime (seconds). There is no implicit grant for a missing row.
type IssuerPolicies struct {
	Publication     []ListPolicy
	Revocation      []RevocationGrant
	Certificates    []decision.Policy
	LifetimeSeconds uint64
}

// ReviewAlert is a non-sensitive, local indication of a review due. It
// contains neither operator notes nor key, token or account identifiers.
type ReviewAlert struct {
	Generation uuid.UUID
	Operation  decision.Operation
	ReviewAt   time.Time
}

// Digest returns the public policy reference to prepare with the revision.
// An expiration is rechecked when activating, and again on each operation.
func (p IssuerPolicies) Digest(at time.Time) (registry.Digest, error) {
	var zero registry.Digest
	if len(p.Publication) > registry.MaxPlanIssuers || len(p.Revocation) > registry.MaxPlanBindings ||
		len(p.Certificates) > registry.MaxPlanBindings || p.LifetimeSeconds == 0 ||
		p.LifetimeSeconds > uint64((1<<63-1)/time.Second) || at.IsZero() {
		return zero, registry.ErrInvalid
	}
	seen := make(map[decision.Scope]bool)
	for _, row := range p.Certificates {
		if !row.ValidRow(at, registry.MaxProvisionerBytes) || row.Scope.Protocol == decision.Publisher || seen[row.Scope] {
			return zero, registry.ErrInvalid
		}
		seen[row.Scope] = true
	}
	for _, grant := range p.Revocation {
		if !grant.Policy.ValidRow(at, registry.MaxProvisionerBytes) || grant.Policy.Exception != nil ||
			grant.Policy.Scope.Protocol == decision.Publisher || !grant.Self && !grant.Token {
			return zero, registry.ErrInvalid
		}
	}
	for _, rule := range p.Publication {
		if !rule.Policy.ValidRow(at, registry.MaxProvisionerBytes) || rule.Policy.Scope.Protocol != decision.Publisher ||
			rule.Scope == zero {
			return zero, registry.ErrInvalid
		}
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > registry.MaxRevisionBytes {
		return zero, registry.ErrInvalid
	}
	return sha256.Sum256(append([]byte("issuer-policies/v1\x00"), raw...)), nil
}

// checkIssuerPolicies requires a separate usable publication policy for
// every retained population, even after certificate issuance is disabled.
func checkIssuerPolicies(spec registry.RevisionSpec, p IssuerPolicies, at time.Time) error {
	generations := make(map[uuid.UUID]registry.IssuerSpec)
	for _, issuer := range spec.Issuers {
		generations[issuer.Path.Generation] = issuer
	}
	required, err := publicationOwners(spec)
	if err != nil {
		return err
	}
	for _, rule := range p.Publication {
		issuer, ok := required[rule.Scope]
		scope := rule.Policy.Scope
		if !ok || issuer.Path.Generation != scope.Generation || issuer.Profile != scope.Signer {
			return registry.ErrConflict
		}
		state := issuer.State
		if state == decision.Prepared {
			// Evaluate whether the row could maintain a list on activation.
			// No signature or change of state follows from this preflight.
			state = decision.Restricted
		}
		req := decision.Request{Scope: scope, Authorized: true, Intent: decision.PublishCRL,
			Proof: decision.AuthorizedPublication, State: state, SignerKey: decision.Clear, SigningReady: true, Now: at}
		if !decision.Evaluate(req, rule.Policy).Allowed() {
			return registry.ErrConflict
		}
		delete(required, rule.Scope)
	}
	if len(required) != 0 {
		return registry.ErrConflict
	}
	for _, row := range p.Certificates {
		issuer, ok := generations[row.Scope.Generation]
		if !ok || issuer.Profile != row.Scope.Signer || issuer.State == decision.Retired {
			return registry.ErrConflict
		}
	}
	for _, grant := range p.Revocation {
		scope := grant.Policy.Scope
		issuer, ok := generations[scope.Generation]
		if !ok || issuer.Profile != scope.Signer || issuer.State == decision.Retired || issuer.CRLScope == (registry.Digest{}) {
			return registry.ErrConflict
		}
		req := decision.Request{Scope: scope, Intent: decision.Revoke, Proof: decision.AuthorizedRevocation, Authorized: true, State: issuer.State, Now: at}
		if !decision.Evaluate(req, grant.Policy).Allowed() {
			return registry.ErrConflict
		}
	}
	return nil
}
