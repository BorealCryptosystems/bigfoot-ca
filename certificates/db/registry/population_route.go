// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// PreviewIssuer resolves the authenticated selection without consuming the
// intent. The caller compares this result with the durable assignment.
func (s *Store) PreviewIssuer(expected Revision, req Selection) (Assignment, error) {
	k, err := req.normalize()
	if err != nil {
		return Assignment{}, err
	}
	return s.previewGroupRoute(expected, k)
}

// PreviewSuccessor reads the exact predecessor and the current group. A
// holder cannot supply the destination of an administrative remediating move.
func (s *Store) PreviewSuccessor(expected Revision, id uuid.UUID, op Operation) (Assignment, error) {
	if !validID(id) || op != Renew && op != Rekey {
		return Assignment{}, ErrInvalid
	}
	prior, err := s.Issuance(id)
	if err != nil {
		return Assignment{}, err
	}
	r := prior.Request
	if r.Protocol != Native {
		return Assignment{}, ErrInvalid
	}
	p, err := s.LoadProposal(expected.Candidate)
	if err != nil {
		return Assignment{}, err
	}
	b, err := p.requestBinding(r)
	if err != nil {
		return Assignment{}, err
	}
	k := routingKey{
		Protocol: Native, Provisioner: b.Provisioner, Principal: r.Principal,
		Previous: id, Operation: op, Population: r.Assignment.Population, Explicit: r.Path.Generation,
	}
	return s.previewGroupRoute(expected, k)
}

func (s *Store) previewGroupRoute(expected Revision, k routingKey) (Assignment, error) {
	var out Assignment
	err := s.run(false, func(tx transaction) error {
		head, p, err := s.active(tx)
		if err != nil {
			return err
		}
		if head != expected || !present(head.Candidate) {
			return k.staleRevision()
		}
		out, _, err = s.groupRoute(tx, head, p, k, s.PopulationTime())
		return err
	})
	if err != nil {
		return Assignment{}, err
	}
	return out, nil
}

// groupRoute intersects the existing provisioner binding with the operation
// window. A policy can select a permitted generation but cannot enlarge the
// binding or substitute a different explicit choice.
func (s *Store) groupRoute(tx transaction, rev Revision, p Proposal, k routingKey, at time.Time) (Assignment, IssuerSpec, error) {
	empty := Assignment{}
	original, err := k.resolve(p)
	historicalOnly := false
	if err != nil {
		if !validID(k.Previous) || k.Protocol != Native || !validID(k.Explicit) ||
			k.Operation != Renew && k.Operation != Rekey {
			return empty, IssuerSpec{}, err
		}
		original = p.issuer(k.Explicit)
		if original.State != decision.RevocationOnly {
			return empty, IssuerSpec{}, err
		}
		historicalOnly = true
	}
	b, err := p.binding(k.Protocol, k.Provisioner, k.Principal)
	if err != nil {
		return empty, IssuerSpec{}, err
	}
	a := Assignment{
		Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: rev,
		Path: original.Path, Policy: p.Policy, Population: b.Population,
	}
	if a.Population == "all" {
		a.Population = ""
	}
	head, c, err := s.currentGroups(tx)
	if err != nil {
		return empty, IssuerSpec{}, err
	}
	group, err := c.named(k.GroupName)
	op := decision.Issue
	var previous uuid.UUID
	if k.Protocol == ACME && validID(k.Previous) {
		group, err = s.acmeReplacementGroup(tx, c, head.Digest, k.Previous, k.Principal, sha256.Sum256([]byte(k.Provisioner)))
	} else if validID(k.Previous) {
		if historicalOnly && (!present(head.Digest) || b.EffectivePopulation() != population(k.Population)) {
			return empty, IssuerSpec{}, ErrConflict
		}
		if !present(head.Digest) {
			return a, original, nil
		}
		old, e := s.reservation(tx, k.Previous)
		if e != nil || old.Request.Path.Generation != k.Explicit ||
			old.Request.Provisioner != sha256.Sum256([]byte(k.Provisioner)) || old.Request.Principal != k.Principal {
			return empty, IssuerSpec{}, ErrConflict
		}
		m, e := s.memberAt(tx, k.Previous, head.Digest)
		if e != nil {
			return empty, IssuerSpec{}, e
		}
		group, err = c.group(m.Current)
		previous = k.Explicit
		op = decision.Operation(k.Operation)
	}
	if err != nil {
		return empty, IssuerSpec{}, err
	}
	if group.State == GroupArchived || !validID(k.Previous) && !group.permits(b, DefaultGroupID(c.Authority)) {
		return empty, IssuerSpec{}, populationDenied("GROUP_DENIED")
	}
	if !present(head.Digest) {
		return a, original, nil
	}
	a.Group = group.ID
	a.GroupRevision = head.Digest
	if k.Protocol == ACME && validID(k.Previous) {
		// The CSR determines the operation. Keep the fixed issuer and
		// defer the operation window to the guarded finalization.
		return a, original, nil
	}
	window := c.rules(group).RoutingWindow(op, at, previous)
	if window.Reason != "" {
		return empty, IssuerSpec{}, &PopulationError{Code: window.Reason, Decision: window}
	}
	target := window.Generation
	if target == [16]byte{} || target == original.Path.Generation {
		if historicalOnly {
			return empty, IssuerSpec{}, ErrConflict
		}
		return a, original, nil
	}
	if !validID(k.Previous) && validID(k.Explicit) || validID(b.Fixed) || !slices.Contains(b.Allowed, uuid.UUID(target)) {
		return empty, IssuerSpec{}, populationDenied("ISSUER_UNAVAILABLE")
	}
	selected := p.issuer(uuid.UUID(target))
	if !usableForBinding(selected.State) {
		return empty, IssuerSpec{}, populationDenied("ISSUER_UNAVAILABLE")
	}
	a.Path = selected.Path
	return a, selected, nil
}

// checkMigration is deliberately narrower than an assignment check: it
// only admits a native successor under an explicit, live migration window.
// The guard checks the verified subject, usages and proofs before dispatch.
func (s *Store) checkMigration(tx transaction, r Request, prior Reservation) error {
	head, catalog, err := s.currentGroups(tx)
	if err != nil {
		return err
	}
	if r.Assignment.GroupRevision != head.Digest {
		return ErrConflict
	}
	member, err := s.memberAt(tx, prior.ID, head.Digest)
	if err != nil {
		return err
	}
	if member.Current != r.Assignment.Group {
		return ErrConflict
	}
	group, err := catalog.group(member.Current)
	if err != nil || group.State == GroupArchived || group.Policy == nil {
		return ErrConflict
	}
	at, err := s.confirmationTime(tx)
	if err != nil {
		return err
	}
	target, reason := decision.PopulationGeneration(group.Policy, decision.Operation(r.Operation), at, prior.Request.Path.Generation)
	if reason != "" || target != r.Path.Generation {
		return ErrConflict
	}
	return nil
}
