// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"fmt"
	"slices"
)

// ErrPopulationLimit reports an explicit identity assignment over its current
// limit, without revealing any of the affected principals.
var ErrPopulationLimit = fmt.Errorf("%w: maxPopulationPrincipals exceeded", ErrInvalid)

// Membership is operator configuration, never a caller-supplied policy choice.
// Digests use the authenticated principal representation of each adapter.
const DefaultPopulationPrincipals = 4096

// PrincipalLimit is per explicit identity assignment. A zero Go value
// preserves the old wire format, where the parameter was absent.
func (s RevisionSpec) PrincipalLimit() int {
	if s.MaxPopulationPrincipals == 0 {
		return DefaultPopulationPrincipals
	}
	return s.MaxPopulationPrincipals
}

func population(name string) string {
	if name == "" {
		return "all"
	}
	return name
}

func validPopulation(name string) bool { return name == "" || validProvisioner(name) }

// EffectivePopulation returns the policy scope selected by this binding.
func (b IssuerBinding) EffectivePopulation() string { return population(b.Population) }

func validatePopulationBindings(bindings []IssuerBinding, limit int) error {
	type key struct {
		protocol    Protocol
		provisioner string
	}
	populations := make(map[key]map[string]bool)
	members := make(map[key]map[Digest]bool)
	defaults := make(map[key]bool)
	if limit < 1 || limit > 2147483647 {
		return ErrInvalid
	}
	for _, b := range bindings {
		k := key{b.Protocol, b.Provisioner}
		if len(b.Principals) > limit {
			return ErrPopulationLimit
		}
		if !validPopulation(b.Population) {
			return ErrInvalid
		}
		if populations[k] == nil {
			populations[k] = make(map[string]bool)
			members[k] = make(map[Digest]bool)
		}
		if populations[k][b.EffectivePopulation()] {
			return ErrInvalid
		}
		populations[k][b.EffectivePopulation()] = true
		if len(b.Principals) == 0 {
			if defaults[k] {
				return ErrInvalid
			}
			defaults[k] = true
		}
		for _, principal := range b.Principals {
			if !present(principal) || members[k][principal] {
				return ErrInvalid
			}
			members[k][principal] = true
		}
	}
	return nil
}

func (p Proposal) binding(protocol Protocol, name string, principal Digest) (IssuerBinding, error) {
	var fallback IssuerBinding
	for _, b := range p.Spec.Bindings {
		if b.Protocol != protocol || b.Provisioner != name {
			continue
		}
		if present(principal) && slices.Contains(b.Principals, principal) {
			return b, nil
		}
		if len(b.Principals) == 0 {
			fallback = b
		}
	}
	if fallback.Provisioner == "" {
		return IssuerBinding{}, ErrConflict
	}
	return fallback, nil
}

// ResolveBinding resolves an authenticated principal against an operator-owned
// proposal. It neither authenticates the caller nor grants a signing right.
func (p Proposal) ResolveBinding(protocol Protocol, provisioner string, principal Digest) (IssuerBinding, error) {
	b, err := p.binding(protocol, provisioner, principal)
	b.Allowed = slices.Clone(b.Allowed)
	b.Principals = slices.Clone(b.Principals)
	return b, err
}
