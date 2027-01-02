// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "github.com/google/uuid"

// Assignment is the immutable routing fact captured when an operation or
// order is accepted. It is not an authorization to sign. Initial and current
// rights must be checked again at commitment. An ACME adapter persists this
// value in the same immutable record as the order and its authenticated owner.
type Assignment struct {
	Authority  uuid.UUID
	Epoch      uint64
	Revision   Revision
	Path       Path
	Policy     Digest
	Population string `json:",omitempty"`
	// Group is the stable certificate policy identity. Population is the
	// original authenticated binding, which remains independently enforced.
	Group         uuid.UUID `json:",omitzero"`
	GroupRevision Digest    `json:",omitzero"`
}

// Valid checks only structural completeness. The store independently checks
// the active history, policy and protocol assignment before any effect.
func (a Assignment) Valid() bool {
	return validID(a.Group) == present(a.GroupRevision) && validID(a.Authority) && validCounter(a.Epoch) && validCounter(a.Revision.Number) &&
		present(a.Revision.Candidate) && validID(a.Path.Generation) && present(a.Path.Version) &&
		present(a.Path.Chain) && present(a.Policy) && validPopulation(a.Population)
}

// EffectivePopulation preserves the all population of historical assignments.
func (a Assignment) EffectivePopulation() string { return population(a.Population) }

// Selection is built only by a trusted adapter after authentication and
// authorization. Never decode this value from the wire. RequestHash commits
// to the complete canonical request. CSRHash is SHA-256 of the original CSR
// DER, SignedCSRHash the verified confirmation claim. A nil list means the
// field was absent. Preserve all occurrences, including empty ones.
type Selection struct {
	Protocol                           Protocol
	Provisioner                        string
	Intent, Principal, RequestHash     Digest
	CSRHash, SignedCSRHash             Digest
	Selector, SignedSelector           []string
	GroupSelector, SignedGroupSelector []string
}
