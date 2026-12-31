// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// A restriction retains a subset of the rights of each exact policy row.
// Revocation and CRL publication have their own grants. Neither is an
// implicit consequence of a certificate signing permission.
type issuerLifecycle struct {
	generation uuid.UUID
	state      decision.IssuerState
	residual   map[decision.Scope]decision.Rights
	reversible bool
	closure    registry.Closure
}

// successor constructs an unsigned proposal from an authenticated snapshot.
// It never removes an anchor, archives a key or authorizes an activation.
// FinalizePlan and activation recheck the base, transition and obligations.
func (c issuerLifecycle) successor(base registry.Proposal, policies IssuerPolicies, at time.Time) (registry.Proposal, IssuerPolicies, error) {
	var zero registry.Proposal
	var none IssuerPolicies
	previous, err := base.Digest()
	if err != nil {
		return zero, none, err
	}
	policy, err := policies.Digest(at)
	if err != nil || policy != base.Policy || checkIssuerPolicies(base.Spec, policies, at) != nil {
		return zero, none, registry.ErrConflict
	}
	index := slices.IndexFunc(base.Spec.Issuers, func(v registry.IssuerSpec) bool { return v.Path.Generation == c.generation })
	if index < 0 {
		return zero, none, registry.ErrMissing
	}
	old := base.Spec.Issuers[index]
	if c.state != decision.Restricted && c.residual != nil ||
		c.state != decision.RevocationOnly && c.reversible ||
		c.state != decision.Retired && c.closure != (registry.Closure{}) {
		return zero, none, registry.ErrInvalid
	}
	next := base
	next.Plan = nil
	next.Approval = registry.Digest{}
	next.Expected = base.Expected + 1
	next.Previous = previous
	next.Spec.Issuers = slices.Clone(base.Spec.Issuers)
	next.Spec.Issuers[index].State = c.state
	if registry.ValidateRevisionSpec(next.Spec) != nil {
		return zero, none, registry.ErrConflict
	}

	switch c.state {
	case decision.Restricted:
		if old.State != decision.Active || c.residual == nil {
			return zero, none, registry.ErrConflict
		}
		rows := slices.Clone(policies.Certificates)
		count := 0
		for i, row := range rows {
			if row.Scope.Generation != c.generation {
				continue
			}
			keep, ok := c.residual[row.Scope]
			if !ok {
				return zero, none, registry.ErrInvalid
			}
			rows[i], ok = row.RestrictSigning(keep)
			if !ok {
				return zero, none, registry.ErrConflict
			}
			count++
		}
		if count != len(c.residual) {
			return zero, none, registry.ErrInvalid
		}
		policies.Certificates = rows
	case decision.RevocationOnly:
		// Activation requires continued publication for a revocation-only signer.
		if old.CRLScope == (registry.Digest{}) || old.State != decision.Restricted && old.State != decision.Active {
			return zero, none, registry.ErrConflict
		}
		if c.reversible {
			next.Reversible = append(slices.Clone(base.Reversible), c.generation)
		}
	case decision.Retired:
		if old.State != decision.RevocationOnly {
			return zero, none, registry.ErrConflict
		}
		cl := c.closure
		if cl.Generation != c.generation || cl.Certificates == (registry.Digest{}) || cl.Commitments == (registry.Digest{}) || cl.Publication == (registry.Digest{}) {
			return zero, none, registry.ErrInvalid
		}
		next.Reversible = slices.DeleteFunc(slices.Clone(base.Reversible), func(id uuid.UUID) bool { return id == c.generation })
		next.Closures = append(slices.Clone(base.Closures), cl)
		policies.Revocation = slices.DeleteFunc(slices.Clone(policies.Revocation), func(v RevocationGrant) bool { return v.Policy.Scope.Generation == c.generation })
		policies.Publication = slices.DeleteFunc(slices.Clone(policies.Publication), func(v ListPolicy) bool { return v.Policy.Scope.Generation == c.generation })
	default:
		return zero, none, registry.ErrInvalid
	}
	if c.state != decision.Restricted {
		policies.Certificates = slices.DeleteFunc(slices.Clone(policies.Certificates), func(row decision.Policy) bool { return row.Scope.Generation == c.generation })
	}
	if err := checkIssuerPolicies(next.Spec, policies, at); err != nil {
		return zero, none, err
	}
	next.Policy, err = policies.Digest(at)
	if err != nil {
		return zero, none, err
	}
	return next, policies, nil
}
