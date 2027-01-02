// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// CertificateMembership identifies one verified result. Assigned is the
// original group of this leaf. Origin survives intermediate moves and
// successors. Current is the administrative view at Revision.
type CertificateMembership struct {
	Decisions   *PopulationDecisions `json:"decisions,omitempty"`
	Issuance    uuid.UUID            `json:"issuance"`
	Fingerprint Digest               `json:"fingerprint"`
	Assigned    uuid.UUID            `json:"assigned"`
	Current     uuid.UUID            `json:"current"`
	Origin      uuid.UUID            `json:"origin"`
	Revision    PopulationRevision   `json:"revision"`
	Historical  bool                 `json:"historical,omitempty"`
}

type memberOrigin struct {
	Assigned      uuid.UUID
	Origin        uuid.UUID
	DecisionGroup uuid.UUID
	Head          Digest
	Fingerprint   Digest
}

// Legacy group identities are scoped by authority, protocol and provisioner.
// Two equally named bindings never become the same group by coincidence.
func legacyGroup(authority uuid.UUID, r Request) uuid.UUID {
	if r.Assignment.EffectivePopulation() == "all" {
		return DefaultGroupID(authority)
	}
	return uuid.NewHash(sha256.New(), authority, encode([]byte("legacy-group-v1"), []byte(r.Protocol), r.Provisioner[:], []byte(r.Assignment.Population)), 8)
}

func (s *Store) initialMembership(tx transaction, id uuid.UUID, fingerprint Digest) (CertificateMembership, error) {
	v, err := s.reservation(tx, id)
	if err != nil {
		return CertificateMembership{}, err
	}
	m := CertificateMembership{Issuance: id, Fingerprint: fingerprint, Historical: v.Historical}
	a := v.Request.Assignment
	record, err := read[memberOrigin](tx, s.config.index("member-origin", id[:]))
	if err == ErrMissing && !validID(a.Group) {
		// Old receipts are projected on read. Never rewrite their bytes.
		m.Assigned = legacyGroup(s.AuthorityID(), v.Request)
		m.Origin = m.Assigned
	} else {
		if err != nil || record.Fingerprint != fingerprint || !validID(record.Assigned) ||
			!validID(record.Origin) || record.DecisionGroup != a.Group || record.Head != a.GroupRevision {
			return CertificateMembership{}, ErrStore
		}
		m.Assigned, m.Origin = record.Assigned, record.Origin
	}
	if validID(a.Group) {
		e, err := s.effect(tx, v)
		if err != nil || e.State != EffectIssued || e.GroupDecisions == nil || e.GroupDecisions.Revision != a.GroupRevision {
			return CertificateMembership{}, ErrStore
		}
		d := e.GroupDecisions
		if !d.Current.Allowed() || d.Current.Group != a.Group.String() ||
			d.Current.Operation != decision.Operation(v.Request.Operation) ||
			d.Current.Generation != v.Request.Path.Generation ||
			d.Destination == nil && m.Assigned != a.Group ||
			d.Destination != nil && (!d.Destination.Allowed() || d.Destination.Group != m.Assigned.String() || m.Assigned != m.Origin) {
			return CertificateMembership{}, ErrStore
		}
		m.Decisions = d
	}
	m.Current = m.Assigned
	return m, nil
}

// bindMember is called in the same transaction as receipt insertion. An
// unfinished operation therefore cannot be counted in the certificate index.
func (s *Store) bindMember(tx transaction, id uuid.UUID, fingerprint Digest) error {
	v, err := s.reservation(tx, id)
	if err != nil {
		return err
	}
	if v.Historical {
		return nil
	}
	r := v.Request
	a := r.Assignment
	// The original route stores the group version, so a late result cannot
	// be silently reclassified by a more recent configuration.
	first := memberOrigin{Assigned: a.Group, Origin: a.Group, DecisionGroup: a.Group, Head: a.GroupRevision, Fingerprint: fingerprint}
	if !validID(a.Group) {
		first.Assigned = DefaultGroupID(s.AuthorityID())
		first.Origin = first.Assigned
	} else if validID(r.Previous) && r.Operation != Issue {
		previous, err := s.memberAt(tx, r.Previous, a.GroupRevision)
		if err != nil || previous.Current != a.Group {
			return ErrConflict
		}
		first.Origin = previous.Origin
		if r.Operation == Rekey {
			catalog, err := s.catalogAt(tx, a.GroupRevision)
			if err != nil {
				return err
			}
			group, err := catalog.group(a.Group)
			if err != nil {
				return err
			}
			if group.Policy != nil && group.Policy.ReturnToOriginOnCompliantRekey {
				first.Assigned = first.Origin
			}
		}
	}
	if err := insert(tx, s.config.index("member-origin", id[:]), first); err != nil {
		return err
	}
	return nil
}

// GroupMove is an immutable effect in the approved order. The certificate
// fingerprint refers to the exact DER, never the SPKI or just the serial.
type GroupMove struct {
	Fingerprint Digest    `json:"fingerprint"`
	From        uuid.UUID `json:"from"`
	To          uuid.UUID `json:"to"`
	Origin      uuid.UUID `json:"origin"`
	Facts       Digest    `json:"facts"`
}

func (s *Store) memberAt(tx transaction, id uuid.UUID, head Digest) (CertificateMembership, error) {
	result, err := s.result(tx, id)
	if err != nil {
		return CertificateMembership{}, err
	}
	m, err := s.initialMembership(tx, id, result.Fingerprint)
	if err != nil {
		return CertificateMembership{}, err
	}
	if !present(head) {
		return m, nil
	}
	change, err := s.populationPlan(tx, head)
	if err != nil {
		return CertificateMembership{}, err
	}
	m.Revision = PopulationRevision{Number: change.Base.Number + 1, Digest: head}
	for {
		move, found, err := s.lookupMove(tx, change.MovementRoot, result.Fingerprint)
		if err != nil {
			return CertificateMembership{}, err
		}
		if found {
			if move.Origin != m.Origin || !validID(move.To) {
				return CertificateMembership{}, ErrStore
			}
			m.Current = move.To
			break
		}
		if !present(change.PreviousMovement) {
			break
		}
		older, err := s.populationPlan(tx, change.PreviousMovement)
		if err != nil || older.Base.Number >= change.Base.Number {
			return CertificateMembership{}, ErrStore
		}
		change = older
	}
	return m, nil
}

// Membership returns the group of a verified issued certificate. Authorize
// the caller for this CA and its scope before exposing this administrative view.
func (s *Store) Membership(fingerprint Digest) (CertificateMembership, error) {
	if !present(fingerprint) {
		return CertificateMembership{}, ErrInvalid
	}
	var out CertificateMembership
	err := s.run(false, func(tx transaction) error {
		head, err := s.populationHead(tx)
		if err != nil {
			return err
		}
		id, err := read[uuid.UUID](tx, s.config.index("issued-der", fingerprint[:]))
		if err != nil {
			return err
		}
		out, err = s.memberAt(tx, id, head.Digest)
		if err != nil {
			return err
		}
		if out.Fingerprint != fingerprint {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return CertificateMembership{}, err
	}
	return out, nil
}

// PopulationDecisions contains the decisions checked when dispatch was
// committed. It becomes a membership fact only with a verified receipt.
// The immutable catalog supplies the full candidate profile lists.
type PopulationDecisions struct {
	Revision    Digest                       `json:"revision"`
	Current     decision.PopulationDecision  `json:"current"`
	Destination *decision.PopulationDecision `json:"destination,omitempty"`
}

func recordedDecision(d decision.PopulationDecision) decision.PopulationDecision {
	d.Profiles = nil
	d.RekeyProfiles = nil
	return d
}
