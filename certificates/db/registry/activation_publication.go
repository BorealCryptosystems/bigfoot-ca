// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// Only a fully described, independently authorized successor may publish
// before activation. Neither a live scope nor a live generation can be
// redirected by supplying a proposal. The proposal is reloaded under the
// publication guard at every boundary.
func (p *publicationPlan) checkProposal(tx transaction, head Revision, active Proposal) (Proposal, error) {
	s := p.store
	a := p.auth
	r := a.Reservation
	if a.Policy.Issuer.PublishCRL != decision.Allow {
		return Proposal{}, ErrConflict
	}
	q, err := s.proposal(tx, a.Candidate)
	if err != nil {
		return Proposal{}, err
	}
	if err = s.checkPlanVersion(tx, q, a.Candidate); err != nil {
		return Proposal{}, err
	}
	v := q.issuer(r.Owner.Generation)
	old := active.issuer(r.Owner.Generation)
	if q.Epoch != s.Epoch() || q.Expected != head.Number || q.Previous != head.Candidate ||
		!exactDomains(p.owner.domains, q.Participants) || v.Path != r.Owner || v.CRLScope != r.Scope || v.Profile != a.Facts.Scope.Signer ||
		v.State != a.Facts.State || v.State == decision.Prepared || v.State == decision.Retired ||
		old.State != 0 && old.State != decision.Prepared || q.transition(active) != nil {
		return Proposal{}, ErrConflict
	}
	if v.State != decision.RevocationOnly {
		if err := s.checkImportedRole(tx, v.Path.Generation); err != nil {
			return Proposal{}, err
		}
	}
	return q, nil
}

func (p *publicationPlan) publicationStatus() (CRLStatus, error) {
	s := p.store
	r := p.auth.Reservation
	if present(p.auth.Candidate) {
		err := s.run(false, func(tx transaction) error {
			head, active, err := s.active(tx)
			if err != nil {
				return err
			}
			q, err := p.checkProposal(tx, head, active)
			if err != nil {
				return err
			}
			p.continuity = q.issuer(r.Owner.Generation).ContinuityFrom != uuid.Nil
			return nil
		})
		if err != nil {
			return CRLStatus{}, err
		}
		if p.continuity {
			h, _, err := s.ContinuityPublication(p.auth.Candidate, r.Owner)
			return h, err
		}
	}
	return s.CRLStatus(r.Scope)
}

// A new managed scope may be staged and privately read back but cannot
// become a public route until the corresponding revision is active.
func (s *Store) checkDistributionOwner(tx transaction, owner Path, scope Digest) error {
	head, q, err := s.active(tx)
	if err != nil {
		return err
	}
	if !present(head.Candidate) {
		return requireAbsent(tx, s.config.index("prepublication", scope[:]))
	}
	v := q.issuer(owner.Generation)
	if v.CRLScope != scope || v.State == 0 || v.State == decision.Prepared || v.State == decision.Retired {
		return ErrConflict
	}
	if v.Path != owner {
		// A recertification preserves the previous confirmed list. Never
		// accept a staged list or a historical route of another generation.
		h, err := s.crlHead(tx, scope)
		if err != nil {
			return err
		}
		if h.Policy.Owner != v.Path || h.Published.Owner != owner || present(h.Staged) {
			return ErrConflict
		}
		return s.crlKey(tx, v.Path)
	}
	return nil
}

// Check each distinct managed population outside the write transaction,
// then pin its exact proof for the final comparison. A continuous handover
// validates its source and successor together against the same ledger.
func (p *activationPlan) checkLists() error {
	q := p.proposal
	current := Proposal{}
	if present(p.input.Expected.Candidate) {
		var err error
		current, err = p.s.LoadProposal(p.input.Expected.Candidate)
		if err != nil {
			return err
		}
	}
	service := 0
	shared := make(map[Digest]bool)
	for _, v := range q.Spec.Issuers {
		if v.State != decision.Prepared && v.State != decision.Retired {
			service++
		}
	}
	for _, t := range p.input.Continuity {
		v := q.issuer(t.Target.Generation)
		prev := current.issuer(t.Target.Generation)
		if t.Target != v.Path || t.Candidate != p.input.Candidate || v.ContinuityFrom == uuid.Nil ||
			v.State != decision.Active || prev.State != 0 && prev.State != decision.Prepared {
			return ErrConflict
		}
		if _, ok := p.transfers[t.Target.Generation]; ok {
			return ErrConflict
		}
		if len(t.Readings) > 16*32 {
			return ErrInvalid
		}
		t.Readings = append([]ContinuityReading(nil), t.Readings...)
		if err := p.s.checkContinuityTransfer(q, v, p.input.Candidate, p.started, t); err != nil {
			return err
		}
		p.transfers[t.Target.Generation] = t
		if q.issuer(v.ContinuityFrom).CRLScope == v.CRLScope {
			shared[v.CRLScope] = true
		}
	}
	for _, v := range q.Spec.Issuers {
		if v.State == decision.Prepared || v.State == decision.Retired {
			continue
		}
		if v.ContinuityFrom != uuid.Nil {
			prev := current.issuer(v.Path.Generation)
			if prev.State == 0 || prev.State == decision.Prepared {
				if _, ok := p.transfers[v.Path.Generation]; !ok {
					return ErrConflict
				}
				continue
			}
		}
		if !present(v.CRLScope) {
			if service > 1 || v.State == decision.RevocationOnly {
				return ErrConflict
			}
			continue
		}
		if shared[v.CRLScope] {
			continue
		}
		if _, ok := p.scopes[v.CRLScope]; ok {
			continue
		}
		h, err := p.s.CRLStatus(v.CRLScope)
		if err != nil {
			return err
		}
		owner := q.issuer(h.Policy.Owner.Generation)
		if owner.CRLScope != v.CRLScope || owner.State == decision.Prepared || owner.State == decision.Retired {
			return ErrConflict
		}
		if owner.Path != h.Policy.Owner {
			old := current.issuer(owner.Path.Generation)
			if old.Path != h.Policy.Owner || old.State == decision.Prepared || old.CRLScope != v.CRLScope || p.mode == reopenPlan || p.mode == publisherPlan {
				return ErrConflict
			}
		}
		if p.mode == publisherPlan {
			if h.Phase == CRLSuspended || h.Pending != nil && !present(h.Staged) {
				return ErrUncertain
			}
			continue
		}
		if err := p.s.CheckPublicationEvidence(v.CRLScope); err != nil {
			return err
		}
		p.scopes[v.CRLScope] = h.Published
	}
	return nil
}

func (p *activationPlan) recheckLists(tx transaction, at time.Time) error {
	for id, t := range p.transfers {
		if _, err := p.s.transferFacts(tx, p.proposal, p.proposal.issuer(id), p.input.Candidate, at, t); err != nil {
			return err
		}
	}
	_, previous, err := p.s.active(tx)
	if err != nil {
		return err
	}
	for ref, prior := range p.scopes {
		owner := previous.issuer(prior.Owner.Generation)
		if owner.State == 0 || owner.State == decision.Prepared {
			candidate, err := read[Digest](tx, p.s.config.index("prepublication", ref[:]))
			if err == nil && candidate != p.input.Candidate {
				return ErrConflict
			}
			if err != nil && (err != ErrMissing || present(p.input.Expected.Candidate)) {
				return ErrConflict
			}
		}
		h, err := p.s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		target := p.proposal.issuer(h.Policy.Owner.Generation)
		if h.Published != prior || target.CRLScope != ref || h.Policy.Owner != target.Path && h.Policy.Owner != owner.Path {
			return ErrConflict
		}
		if err = p.s.checkPublicationEvidence(tx, ref, at); err != nil {
			return err
		}
		if target.Path != h.Policy.Owner {
			if err := p.s.crlKey(tx, target.Path); err != nil {
				return err
			}
		}
	}
	return nil
}

// A change of certificate or parent on the same generation changes neither
// the signing key nor the sequence. The active revision fences the old
// producer. No pending reservation or cross-generation move is permitted.
func (p *activationPlan) adoptPaths(tx transaction) error {
	for ref := range p.scopes {
		h, err := p.s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		next := p.proposal.issuer(h.Policy.Owner.Generation)
		if next.Path == h.Policy.Owner {
			continue
		}
		if h.Pending != nil || h.Phase != CRLOpen || next.CRLScope != ref || next.Path.Generation != h.Policy.Owner.Generation {
			return ErrConflict
		}
		h.Policy.Owner = next.Path
		if err = p.s.updateCRL(tx, h); err != nil {
			return err
		}
	}
	return nil
}

// An imported or incomplete scope can only be opened by the offline
// publisher until the next confirmed list. A live pending producer cannot.
func (p *activationPlan) reopenScope(tx transaction, v IssuerSpec) error {
	if p.mode != publisherPlan || !present(v.CRLScope) {
		return p.s.revisionScope(tx, v)
	}
	h, err := p.s.crlHead(tx, v.CRLScope)
	if err != nil {
		return err
	}
	if h.Phase == CRLSuspended || h.Pending != nil && !present(h.Staged) {
		return ErrUncertain
	}
	if !p.s.scopeMember(tx, h, v.Path.Generation) || h.Policy.Owner != p.proposal.issuer(h.Policy.Owner.Generation).Path || h.Policy.Owner.Generation != v.Path.Generation && v.State != decision.RevocationOnly {
		return ErrConflict
	}
	return nil
}
