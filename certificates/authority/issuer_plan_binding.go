// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

type bindingAction string

const (
	addIssuer     bindingAction = "add"
	defaultIssuer bindingAction = "default"
	moveIssuer    bindingAction = "move"
)

// A change targets a resolved adapter ID and exactly one population.
// Omitting a population never chooses between two matching bindings.
type bindingChange struct {
	Action      bindingAction
	Provisioner string
	Population  string
	From, To    uuid.UUID
}

func (c bindingChange) resolve(spec registry.RevisionSpec, adapter provisioner.Type) (int, error) {
	switch adapter {
	case provisioner.TypeJWK, provisioner.TypeACME, provisioner.TypeX5C, provisioner.TypeK8sSA, provisioner.TypeOIDC, provisioner.TypeSCEP:
	default:
		return -1, registry.ErrInvalid
	}
	index := -1
	for i, b := range spec.Bindings {
		if b.Provisioner != c.Provisioner || c.Population != "" && b.EffectivePopulation() != c.Population {
			continue
		}
		if index >= 0 {
			return -1, registry.ErrConflict
		}
		index = i
	}
	if index < 0 {
		return -1, registry.ErrMissing
	}
	b := spec.Bindings[index]
	if b.Protocol == registry.RA || (b.Protocol == registry.ACME) != (adapter == provisioner.TypeACME) || adapter != provisioner.TypeJWK && b.Fixed == uuid.Nil {
		return -1, registry.ErrInvalid
	}
	return index, nil
}

func (c bindingChange) apply(b registry.IssuerBinding, adapter provisioner.Type) (registry.IssuerBinding, error) {
	if c.To == uuid.Nil || c.To == c.From || (c.Action == moveIssuer) != (c.From != uuid.Nil) {
		return registry.IssuerBinding{}, registry.ErrInvalid
	}
	if b.Fixed != uuid.Nil {
		if c.Action == moveIssuer {
			if b.Fixed != c.From {
				return registry.IssuerBinding{}, registry.ErrConflict
			}
			b.Fixed = c.To
			return b, nil
		}
		if adapter != provisioner.TypeJWK || c.Action != addIssuer {
			return registry.IssuerBinding{}, registry.ErrInvalid
		}
		b.Default = b.Fixed
		b.Allowed = []uuid.UUID{b.Fixed}
		b.Fixed = uuid.Nil
	}
	b.Allowed = slices.Clone(b.Allowed)
	dst := slices.Index(b.Allowed, c.To)
	switch c.Action {
	case addIssuer:
		if dst >= 0 {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		b.Allowed = append(b.Allowed, c.To)
	case defaultIssuer:
		if dst < 0 || b.Default == c.To {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		b.Default = c.To
	case moveIssuer:
		src := slices.Index(b.Allowed, c.From)
		if src < 0 {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		if dst >= 0 {
			b.Allowed = slices.Delete(b.Allowed, src, src+1)
		} else {
			b.Allowed[src] = c.To
		}
		if b.Default == c.From {
			b.Default = c.To
		}
	default:
		return registry.IssuerBinding{}, registry.ErrInvalid
	}
	return b, nil
}

// The caller supplies the adapter from the current authenticated service,
// never from a request. Retain other populations, membership and list order.
func (c bindingChange) selection(spec registry.RevisionSpec, adapter provisioner.Type) (registry.RevisionSpec, error) {
	if registry.ValidateRevisionSpec(spec) != nil {
		return registry.RevisionSpec{}, registry.ErrInvalid
	}
	index, err := c.resolve(spec, adapter)
	if err != nil {
		return registry.RevisionSpec{}, err
	}
	next, err := c.apply(spec.Bindings[index], adapter)
	if err != nil {
		return registry.RevisionSpec{}, err
	}
	spec.Bindings = slices.Clone(spec.Bindings)
	spec.Bindings[index] = next
	if registry.ValidateRevisionSpec(spec) != nil {
		return registry.RevisionSpec{}, registry.ErrConflict
	}
	return spec, nil
}

// A new issuer cannot inherit an exception or turn a conditional signature
// into an unconditional grant. An exceptional row needs a separate decision.
// Revocation grants on the old issuer are never consumed by this projection.
func successorPolicy(original decision.Policy, target registry.IssuerSpec) (decision.Policy, error) {
	if target.Path.Generation == uuid.Nil || original.Scope.Generation == target.Path.Generation ||
		target.State != decision.Active || !target.Profile.ValidSigner() {
		return decision.Policy{}, registry.ErrInvalid
	}
	if original.Exception != nil || len(original.Exceptions) > 0 || original.CertificateSigning == decision.ByException || original.CRLSigning == decision.ByException {
		return decision.Policy{}, registry.ErrConflict
	}
	row := original.Clone()
	row.Scope.Generation = target.Path.Generation
	row.Scope.Signer = target.Profile
	return row, nil
}
