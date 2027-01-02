// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// PopulationRequest is a command for one authenticated authority. An action
// that changes policy or membership only prepares a plan. Approval and
// activation reference its exact lowercase SHA-256 fingerprint separately.
type PopulationRequest struct {
	Action      string                     `json:"action"`
	Group       string                     `json:"group,omitempty"`
	Groups      []string                   `json:"groups,omitempty"`
	From        string                     `json:"from,omitempty"`
	To          string                     `json:"to,omitempty"`
	Name        string                     `json:"name,omitempty"`
	Description string                     `json:"description,omitempty"`
	Reason      string                     `json:"reason,omitempty"`
	Fingerprint string                     `json:"fingerprint,omitempty"`
	Cursor      string                     `json:"cursor,omitempty"`
	Algorithm   string                     `json:"algorithm,omitempty"`
	Subject     decision.Algorithm         `json:"subject,omitzero"`
	Select      decision.SelectionFilter   `json:"select,omitzero"`
	Operation   decision.Operation         `json:"operation,omitempty"`
	At          time.Time                  `json:"at,omitzero"`
	Limit       int                        `json:"limit,omitempty"`
	Emergency   bool                       `json:"emergency,omitempty"`
	Activate    bool                       `json:"activate,omitempty"`
	Policy      *decision.PopulationPolicy `json:"policy,omitempty"`
	Restriction *decision.Restriction      `json:"restriction,omitempty"`
	Exception   *decision.Exemption        `json:"exception,omitempty"`
	Access      []registry.GroupAccess     `json:"access,omitzero"`
	Facts       *decision.PopulationFacts  `json:"facts,omitempty"`
}

// PopulationView is an administrator-only projection. All named groups
// have stable IDs. Counts and findings refer to the reported instant.
type PopulationView struct {
	Before       *registry.PopulationCatalog      `json:"before,omitempty"`
	Authority    uuid.UUID                        `json:"authority"`
	Revision     registry.PopulationRevision      `json:"revision"`
	At           time.Time                        `json:"at"`
	Action       string                           `json:"action"`
	Fingerprint  string                           `json:"fingerprint,omitempty"`
	Plan         *registry.PopulationPlan         `json:"plan,omitempty"`
	Plans        []registry.PopulationPlan        `json:"plans,omitempty"`
	Approval     *registry.PopulationApproval     `json:"approval,omitempty"`
	Activation   *registry.PopulationActivation   `json:"activation,omitempty"`
	Groups       []registry.CertificateGroup      `json:"groups,omitempty"`
	Counts       map[string]int                   `json:"counts,omitempty"`
	Members      []registry.CertificateMembership `json:"members,omitempty"`
	Moves        []registry.GroupMove             `json:"moves,omitempty"`
	Restrictions []decision.Restriction           `json:"restrictions,omitempty"`
	Exceptions   []decision.Exemption             `json:"exceptions,omitempty"`
	Timeline     []PopulationPeriod               `json:"timeline,omitempty"`
	Findings     []decision.PolicyFinding         `json:"findings,omitempty"`
	Selection    *decision.SelectionReport        `json:"selection,omitempty"`
	Decision     *decision.PopulationDecision     `json:"decision,omitempty"`
	Summary      *decision.ExposureSummary        `json:"summary,omitempty"`
	Inventory    []decision.ExposureItem          `json:"inventory,omitempty"`
	Exposure     []decision.ExposureItem          `json:"exposure,omitempty"`
	Cursor       string                           `json:"cursor,omitempty"`
	Assumptions  []string                         `json:"assumptions,omitempty"`
}
