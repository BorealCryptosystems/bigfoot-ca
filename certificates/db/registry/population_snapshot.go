// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"github.com/google/uuid"
	"time"
)

// MergeExclusions counts members retained in their source groups when
// a merge is prepared. A revocation takes precedence over validity dates.
type MergeExclusions struct {
	Revoked uint64 `json:"revoked"`
	Expired uint64 `json:"expired"`
	Future  uint64 `json:"future"`
}

// PopulationPlan is the immutable commitment shared by preview, approval
// and activation. Catalog and MovementRoot bind content, not storage paths.
type PopulationPlan struct {
	Command          string             `json:"command,omitempty"`
	Parameters       Digest             `json:"parameters,omitzero"`
	ReferenceTime    time.Time          `json:"referenceTime,omitzero"`
	Authority        uuid.UUID          `json:"authority"`
	Epoch            uint64             `json:"epoch"`
	Issuers          Revision           `json:"issuers"`
	Base             PopulationRevision `json:"base"`
	Action           string             `json:"action"`
	Author           string             `json:"author"`
	Reason           string             `json:"reason"`
	At               time.Time          `json:"at"`
	Catalog          Digest             `json:"catalog"`
	MovementRoot     Digest             `json:"movementRoot"`
	PreviousMovement Digest             `json:"previousMovement"`
	Count            uint64             `json:"count"`
	MergeExclusions  MergeExclusions    `json:"mergeExclusions,omitzero"`
	Emergency        bool               `json:"emergency,omitempty"`
	Dependencies     Digest             `json:"dependencies"`
}

func (s *Store) populationPlan(tx transaction, ref Digest) (PopulationPlan, error) {
	v, err := read[PopulationPlan](tx, s.config.index("group-plan", ref[:]))
	if err != nil || !present(ref) || publicHash(v) != ref || v.Authority != s.AuthorityID() ||
		v.Epoch > s.Epoch() || !present(v.Catalog) || (v.Count != 0) != present(v.MovementRoot) {
		return PopulationPlan{}, ErrStore
	}
	return v, nil
}
