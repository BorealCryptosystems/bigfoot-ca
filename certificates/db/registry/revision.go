// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// RevisionSpec describes a complete local selection. Order is significant
// in the fingerprint, even for lists whose membership is used as a set.
type RevisionSpec struct {
	Issuers  []IssuerSpec
	Bindings []IssuerBinding
}

// IssuerSpec references public identities registered in the same authority.
// A zero CRLScope declares no local list. Multi-issuer activation requires\n// independent evidence of each required scope before switching.
// ContinuityFrom authorizes no use on its own. The registry requires the
// independently verified dossier for the exact candidate.
type IssuerSpec struct {
	Path           Path
	Profile        decision.Algorithm
	KeyRef         Digest
	CRLScope       Digest
	State          decision.IssuerState
	MaxAgeSeconds  uint64
	ContinuityFrom uuid.UUID
}

// IssuerBinding selects either a fixed target, or (only for initial native
// requests) a non-empty allowlist containing the default.
type IssuerBinding struct {
	Protocol    Protocol
	Provisioner string
	Fixed       uuid.UUID
	Allowed     []uuid.UUID
	Default     uuid.UUID
	Population  string   `json:",omitempty"`
	Principals  []Digest `json:",omitempty"`
}

func validProvisioner(name string) bool {
	return name != "" && len(name) <= MaxProvisionerBytes && utf8.ValidString(name) &&
		strings.TrimSpace(name) == name && strings.IndexFunc(name, unicode.IsControl) < 0
}

func usableForBinding(s decision.IssuerState) bool {
	return s == decision.Active || s == decision.Restricted
}

// Maximum accepted plan dimensions. An encoded proposal (including
// bindings, participants and closure evidence) must also fit a single
// atomic record on every supported local engine.
const (
	MaxRevisionBytes    = maxRecord
	MaxPlanIssuers      = 256
	MaxPlanBindings     = 1024
	MaxProvisionerBytes = 256
)

// ValidateRevisionSpec checks structural invariants before opening keys.
// Bounds are upper limits, and the final encoded proposal must also fit
// one registry record. No authorization follows from a successful check.
func ValidateRevisionSpec(spec RevisionSpec) error {
	if len(spec.Issuers) == 0 || len(spec.Issuers) > MaxPlanIssuers || len(spec.Bindings) > MaxPlanBindings {
		return ErrInvalid
	}
	states := make(map[uuid.UUID]decision.IssuerState)
	keys := make(map[Digest]bool)
	for _, v := range spec.Issuers {
		id := v.Path.Generation
		if !validID(id) || !present(v.Path.Version) || !present(v.Path.Chain) ||
			!present(v.KeyRef) || keys[v.KeyRef] || states[id] != 0 || len(v.Profile.Name) > MaxProvisionerBytes || len(v.Profile.Curve) > MaxProvisionerBytes || !v.Profile.ValidSigner() ||
			v.State < decision.Prepared || v.State > decision.Retired ||
			v.MaxAgeSeconds > math.MaxInt64/uint64(time.Second) ||
			v.ContinuityFrom != uuid.Nil && (!validID(v.ContinuityFrom) || v.ContinuityFrom == id) {
			return ErrInvalid
		}
		states[id] = v.State
		keys[v.KeyRef] = true
	}
	// Even compact JSON may expand into large UUID lists. Reject plans
	// that cannot possibly fit before constructing their wire encoding.
	budget := MaxRevisionBytes / 38
	for _, b := range spec.Bindings {
		if len(b.Allowed) > budget {
			return ErrInvalid
		}
		budget -= len(b.Allowed)
	}
	if err := validatePopulationBindings(spec.Bindings); err != nil {
		return err
	}
	for _, v := range spec.Bindings {
		if !validProvisioner(v.Provisioner) || (v.Protocol != Native && v.Protocol != RA && v.Protocol != ACME) {
			return ErrInvalid
		}
		if v.Fixed != uuid.Nil {
			if v.Allowed != nil || v.Default != uuid.Nil || !usableForBinding(states[v.Fixed]) {
				return ErrInvalid
			}
			continue
		}
		if v.Protocol != Native || len(v.Allowed) == 0 || len(v.Allowed) > len(states) {
			return ErrInvalid
		}
		members := make(map[uuid.UUID]bool)
		for _, id := range v.Allowed {
			if members[id] || !usableForBinding(states[id]) {
				return ErrInvalid
			}
			members[id] = true
		}
		if !members[v.Default] {
			return ErrInvalid
		}
	}
	for _, v := range spec.Issuers {
		if from := v.ContinuityFrom; from != uuid.Nil && (states[from] == 0 || !present(v.CRLScope)) {
			return ErrInvalid
		}
	}
	return nil
}

// Closure binds operator attestations for obligations outside this store.
// Local evidence is checked independently, including unresolved effects.
type Closure struct {
	Generation   uuid.UUID
	Certificates Digest
	Commitments  Digest
	Publication  Digest
}

// Proposal is a complete, offline candidate based on a particular revision.
// Policy and Approval refer to the pinned policy set and the attribution of
// the authorized local change. Participants are the required store domains,
// including this registry. Previous is zero only before first activation.
// Reversible enumerates revocation-only generations retaining their signer.
type Proposal struct {
	Plan         *PlanReference      `json:",omitempty"`
	Replicas     *ReplicaRequirement `json:",omitempty"`
	Authority    uuid.UUID
	Epoch        uint64
	Expected     uint64
	Previous     Digest
	Policy       Digest
	Approval     Digest
	Participants []uuid.UUID
	Spec         RevisionSpec
	Reversible   []uuid.UUID
	Closures     []Closure
}

func (p Proposal) encoded() ([]byte, error) { return p.encodeProposal(true) }

func (p Proposal) encodeProposal(approved bool) ([]byte, error) {
	if p.Plan != nil && (!validID(p.Plan.ID) || !validCounter(p.Plan.Version)) {
		return nil, ErrInvalid
	}
	if p.Replicas != nil && !p.Replicas.valid() {
		return nil, ErrInvalid
	}
	if !validID(p.Authority) || !validCounter(p.Epoch) || !validCounter(p.Expected) ||
		!validCounter(p.Expected+1) || present(p.Approval) != approved || !present(p.Policy) ||
		len(p.Participants) == 0 || len(p.Participants) > MaxPlanIssuers ||
		len(p.Closures) > len(p.Spec.Issuers) || len(p.Reversible) > len(p.Spec.Issuers) ||
		ValidateRevisionSpec(p.Spec) != nil {
		return nil, ErrInvalid
	}
	domains := make(map[uuid.UUID]bool)
	for _, id := range p.Participants {
		if !validID(id) || domains[id] {
			return nil, ErrInvalid
		}
		domains[id] = true
	}
	seen := make(map[uuid.UUID]bool)
	for _, id := range p.Reversible {
		if seen[id] || p.issuer(id).State != decision.RevocationOnly {
			return nil, ErrInvalid
		}
		seen[id] = true
	}
	for _, cl := range p.Closures {
		if seen[cl.Generation] || p.issuer(cl.Generation).State != decision.Retired ||
			!present(cl.Certificates) || !present(cl.Commitments) || !present(cl.Publication) {
			return nil, ErrInvalid
		}
		seen[cl.Generation] = true
	}
	b, err := json.Marshal(p)
	if err != nil || len(b) > MaxRevisionBytes {
		return nil, ErrInvalid
	}
	return b, nil
}

// Digest identifies the exact typed candidate before any continuity dossier
// is attached. A changed scope, approval or expected revision invalidates it.
func (p Proposal) Digest() (Digest, error) {
	b, err := p.encoded()
	if err != nil {
		return Digest{}, err
	}
	return revisionDigest(b), nil
}

func revisionDigest(b []byte) Digest {
	return sha256.Sum256(append([]byte("bigfoot/issuer-revision/v1\x00"), b...))
}

func (p Proposal) issuer(id uuid.UUID) IssuerSpec {
	for _, v := range p.Spec.Issuers {
		if v.Path.Generation == id {
			return v
		}
	}
	return IssuerSpec{}
}

func (p Proposal) closure(id uuid.UUID) Closure {
	for _, v := range p.Closures {
		if v.Generation == id {
			return v
		}
	}
	return Closure{}
}
