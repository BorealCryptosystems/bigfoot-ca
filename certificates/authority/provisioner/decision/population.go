// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"time"
)

// PopulationPolicy is one active or proposed policy for a stable group ID.
// The caller resolves the authority and installs only an approved version.
// Group is independent of the historical principal binding in Scope.Population.
type PopulationPolicy struct {
	Group                          string   `json:"group"`
	Version                        uint64   `json:"version"`
	Windows                        []Window `json:"windows"`
	ReturnToOriginOnCompliantRekey bool     `json:"returnToOriginOnCompliantRekey,omitempty"`
}

// PredecessorGeneration selects the issuer of the presented leaf for a
// renewal or rekey. All other generation selectors are canonical UUIDs.
const PredecessorGeneration = "predecessor"

// Window covers [Start,End). Zero instants and zero MaxSeconds mean omitted.
// Times use whole seconds. Deadline limits certificate validity, independently
// of the end of the operation window. Profiles describe the final subject.
type Window struct {
	ID                    string      `json:"id"`
	Operation             Operation   `json:"operation"`
	Allow                 bool        `json:"allow"`
	Generation            string      `json:"generation,omitempty"`
	Profiles              []Algorithm `json:"profiles,omitempty"`
	Start                 time.Time   `json:"start,omitzero"`
	End                   time.Time   `json:"end,omitzero"`
	Deadline              time.Time   `json:"deadline,omitzero"`
	MaxSeconds            int64       `json:"maxSeconds,omitempty"`
	AllowProfileException bool        `json:"allowProfileException,omitempty"`
}

// CryptoRole specifies a single use. A key used in the predecessor proof
// need not be admissible in a newly issued certificate.
type CryptoRole string

const (
	SubjectKey             CryptoRole = "subject"
	HolderProof            CryptoRole = "holder-proof"
	ReplacementKey         CryptoRole = "new-key"
	CertificateSignature   CryptoRole = "certificate-signature"
	IssuerKey              CryptoRole = "issuer-key"
	ChainSignature         CryptoRole = "chain-signature"
	TrustAnchor            CryptoRole = "anchor"
	CRLSignature           CryptoRole = "crl-signature"
	HistoricalVerification CryptoRole = "historical"
)

// CryptoUse supplies additional verified facts (proof, chain, anchor,
// publication or historical verification). Hash identifies the signature
// hash when present. Components are derived from the complete algorithm.
type CryptoUse struct {
	Role       CryptoRole `json:"role"`
	Algorithm  Algorithm  `json:"algorithm"`
	Hash       string     `json:"hash,omitempty"`
	Generation string     `json:"generation,omitempty"`
}

// RestrictionState is the additional effect while a restriction is active.
type RestrictionState string

const (
	Unrestricted RestrictionState = "allowed"
	Watch        RestrictionState = "watch"
	Deprecated   RestrictionState = "deprecated"
	Restrict     RestrictionState = "restricted"
	Prohibit     RestrictionState = "prohibited"
)

// Restriction applies to the intersection of the supplied selectors. Roles
// and operations must be explicit. At BlockAt a deprecated use becomes
// restricted. Missing BlockAt is advisory only. Only explicitly exemptible
// restrictions accept exceptions.
type Restriction struct {
	ID             string           `json:"id"`
	Version        uint64           `json:"version"`
	State          RestrictionState `json:"state"`
	Author         string           `json:"author"`
	Reason         string           `json:"reason"`
	Reference      string           `json:"reference,omitempty"`
	Group          string           `json:"group,omitempty"`
	Generation     string           `json:"generation,omitempty"`
	Operations     []Operation      `json:"operations"`
	Roles          []CryptoRole     `json:"roles"`
	Family         string           `json:"family,omitempty"`
	Profile        Algorithm        `json:"profile,omitzero"`
	Curve          string           `json:"curve,omitempty"`
	Bits           uint32           `json:"bits,omitempty"`
	Hash           string           `json:"hash,omitempty"`
	Component      Algorithm        `json:"component,omitzero"`
	Start          time.Time        `json:"start,omitzero"`
	End            time.Time        `json:"end,omitzero"`
	BlockAt        time.Time        `json:"blockAt,omitzero"`
	AllowException bool             `json:"allowException,omitempty"`
}

// Exemption is a resolved administrative approval in an active revision.
// Exactly one of RestrictionID or WindowID is required. A window exemption
// adds a specific subject profile only, never a right to change issuer,
// operation, group, or time window. Revocation removes the grant from the
// active revision. Historical revisions remain immutable.
type Exemption struct {
	ID                string    `json:"id"`
	Version           uint64    `json:"version"`
	RestrictionID     string    `json:"restrictionId,omitempty"`
	WindowID          string    `json:"windowId,omitempty"`
	TargetVersion     uint64    `json:"targetVersion"`
	Author            string    `json:"author"`
	Approver          string    `json:"approver"`
	Reason            string    `json:"reason"`
	Reference         string    `json:"reference,omitempty"`
	Group             string    `json:"group,omitempty"`
	PredecessorSHA256 string    `json:"predecessorSHA256,omitempty"`
	Generation        string    `json:"generation,omitempty"`
	Operation         Operation `json:"operation"`
	Profile           Algorithm `json:"profile,omitzero"`
	Start             time.Time `json:"start"`
	End               time.Time `json:"end"`
	Deadline          time.Time `json:"deadline,omitzero"`
	MaxSeconds        int64     `json:"maxSeconds,omitempty"`
}

// PopulationRules combines the current group's active policy (nil when
// inactive) and applicable approved authority-wide rules. No rule derives
// its authorization from user-supplied fields.
type PopulationRules struct {
	Policy       *PopulationPolicy `json:"policy,omitempty"`
	Restrictions []Restriction     `json:"restrictions,omitempty"`
	Exceptions   []Exemption       `json:"exceptions,omitempty"`
}

// PopulationFacts is the resolved candidate before signing. The adapter
// derives all fields from trusted state, the rendered leaf and evidence.
// NotAfter already includes ordinary request, CA, path and profile ceilings.
type PopulationFacts struct {
	Group              string      `json:"group"`
	PredecessorSHA256  string      `json:"predecessorSHA256,omitempty"`
	Now                time.Time   `json:"now"`
	NotBefore          time.Time   `json:"notBefore,omitzero"`
	NotAfter           time.Time   `json:"notAfter,omitzero"`
	Operation          Operation   `json:"operation"`
	Generation         [16]byte    `json:"generation"`
	PreviousGeneration [16]byte    `json:"previousGeneration,omitzero"`
	Subject            Algorithm   `json:"subject,omitzero"`
	Signer             Algorithm   `json:"signer"`
	Uses               []CryptoUse `json:"uses,omitempty"`
}

// RuleReference identifies the exact version consulted by a decision.
type RuleReference struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

// PopulationDecision is the privileged explanation of a policy decision.
// A simulation cannot attest possession or reserve a signature. Consumers
// must redact fields that the requester is not entitled to read.
type PopulationDecision struct {
	Operation     Operation       `json:"operation"`
	Group         string          `json:"group"`
	PolicyVersion uint64          `json:"policyVersion,omitempty"`
	WindowID      string          `json:"windowId,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	At            time.Time       `json:"at"`
	NextChange    time.Time       `json:"nextChange,omitzero"`
	Generation    [16]byte        `json:"generation"`
	Signer        Algorithm       `json:"signer"`
	Subject       Algorithm       `json:"subject,omitzero"`
	Profiles      []Algorithm     `json:"profiles,omitempty"`
	RekeyProfiles []Algorithm     `json:"rekeyProfiles,omitempty"`
	RekeyStart    time.Time       `json:"rekeyStart,omitzero"`
	NotBefore     time.Time       `json:"notBefore,omitzero"`
	NotAfter      time.Time       `json:"notAfter,omitzero"`
	LimitingBound string          `json:"limitingBound,omitempty"`
	Restrictions  []RuleReference `json:"restrictions,omitempty"`
	Exceptions    []RuleReference `json:"exceptions,omitempty"`
	ReviewDue     bool            `json:"reviewDue,omitempty"`
}

// Allowed requires a positive, evaluated operation and no refusal.
func (d PopulationDecision) Allowed() bool {
	return d.Operation != "" && d.Reason == "" && !d.At.IsZero()
}
