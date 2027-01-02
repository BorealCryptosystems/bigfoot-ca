// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"
)

// PopulationDraft is supplied by an authenticated operator. The authority
// derives the actor, checks the exact action rights and pins a base revision.
// A movement selects exact certificate fingerprints, not public key hashes.
type PopulationDraft struct {
	Command       string             `json:"command,omitempty"`
	Parameters    Digest             `json:"parameters,omitzero"`
	ReferenceTime time.Time          `json:"referenceTime,omitzero"`
	Base          PopulationRevision `json:"base"`
	Catalog       PopulationCatalog  `json:"catalog"`
	Action        string             `json:"action"`
	Author        string             `json:"author"`
	Reason        string             `json:"reason"`
	Fingerprints  []Digest           `json:"fingerprints,omitempty"`
	Target        uuid.UUID          `json:"target,omitzero"`
	Emergency     bool               `json:"emergency,omitempty"`
}

// PopulationApproval records the actor separately from the immutable plan.
type PopulationApproval struct {
	Fingerprint Digest    `json:"fingerprint"`
	Actor       string    `json:"actor"`
	At          time.Time `json:"at"`
}

// PopulationActivation is the durable outcome, including both decisions.
type PopulationActivation struct {
	Revision PopulationRevision `json:"revision"`
	Approved PopulationApproval `json:"approved"`
	Actor    string             `json:"actor"`
	At       time.Time          `json:"at"`
}

// Fingerprint covers the whole catalog, the immutable members, historical
// base, exact issuer configuration and the reason for the change.
func (p PopulationPlan) Fingerprint() Digest { return publicHash(p) }

func (s *Store) populationBase(tx transaction, plan PopulationPlan) (PopulationCatalog, error) {
	head, current, err := s.administrativeGroups(tx)
	if err != nil {
		return PopulationCatalog{}, err
	}
	issuer, _, err := s.active(tx)
	if err != nil {
		return PopulationCatalog{}, err
	}
	if head != plan.Base || issuer != plan.Issuers || plan.Epoch != s.Epoch() || plan.Authority != s.AuthorityID() {
		return PopulationCatalog{}, ErrConflict
	}
	return current, nil
}

func checkVersions(current, next PopulationCatalog) error {
	for _, group := range next.Groups {
		if group.Policy == nil {
			continue
		}
		old, err := current.group(group.ID)
		if err == nil && old.Policy != nil && !reflect.DeepEqual(group.Policy, old.Policy) && group.Policy.Version <= old.Policy.Version {
			return ErrConflict
		}
	}
	for _, old := range current.Restrictions {
		for _, v := range next.Restrictions {
			if v.ID == old.ID && !reflect.DeepEqual(v, old) && v.Version <= old.Version {
				return ErrConflict
			}
		}
	}
	for _, old := range current.Exceptions {
		for _, v := range next.Exceptions {
			if v.ID == old.ID && !reflect.DeepEqual(v, old) && v.Version <= old.Version {
				return ErrConflict
			}
		}
	}
	return nil
}

type moveEligibility uint8

const (
	moveEligible moveEligibility = iota + 1
	moveRevoked
	moveExpired
	moveFuture
)

func (s *Store) groupMove(tx transaction, base PopulationRevision, c PopulationCatalog, fp Digest, target uuid.UUID, at time.Time) (GroupMove, moveEligibility, error) {
	var empty GroupMove
	if !present(fp) {
		return empty, 0, ErrInvalid
	}
	dest, err := c.group(target)
	if err != nil || dest.State != GroupActive {
		return empty, 0, ErrConflict
	}
	id, err := read[uuid.UUID](tx, s.config.index("issued-der", fp[:]))
	if err != nil {
		return empty, 0, err
	}
	m, err := s.memberAt(tx, id, base.Digest)
	if err != nil {
		return empty, 0, err
	}
	if m.Historical || m.Current == target || m.Fingerprint != fp {
		return empty, 0, ErrConflict
	}
	if _, err = s.crlDecision(tx, id); err != ErrMissing {
		if err == nil {
			return empty, moveRevoked, nil
		}
		return empty, 0, err
	}
	result, err := s.result(tx, id)
	if err != nil {
		return empty, 0, err
	}
	leaf, err := x509.ParseCertificate(result.Leaf)
	if err != nil {
		return empty, 0, ErrConflict
	}
	if !at.Before(leaf.NotAfter) {
		return empty, moveExpired, nil
	}
	if at.Before(leaf.NotBefore) {
		return empty, moveFuture, nil
	}
	return GroupMove{Fingerprint: fp, From: m.Current, To: target, Origin: m.Origin, Facts: publicHash(m)}, moveEligible, nil
}

// prepare is side-effect free with respect to active policy and signing.
// Published pages become reachable by operators only through a stored plan.
func (s *Store) PreparePopulation(ctx context.Context, d PopulationDraft) (PopulationPlan, error) {
	var plan PopulationPlan
	if ctx == nil || s == nil || s.importing || !groupText(d.Author) || !groupText(d.Reason) ||
		d.Catalog.Authority != s.AuthorityID() || !validCounter(d.Base.Number+1) {
		return plan, ErrInvalid
	}
	if d.Command != "" && (!groupText(d.Command) || !present(d.Parameters) || d.ReferenceTime.IsZero()) {
		return plan, ErrInvalid
	}
	switch d.Action {
	case "configure":
		if len(d.Fingerprints) != 0 || validID(d.Target) {
			return plan, ErrInvalid
		}
	case "move", "split", "merge":
		if len(d.Fingerprints) == 0 || !validID(d.Target) || d.Emergency {
			return plan, ErrInvalid
		}
	default:
		return plan, ErrInvalid
	}
	if err := d.Catalog.validate(); err != nil {
		return plan, err
	}
	id, err := hashJSON("bigfoot/group-catalog/v1", d.Catalog)
	if err != nil {
		return plan, err
	}
	plan = PopulationPlan{
		Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: d.Base, Author: d.Author,
		Action: d.Action, Reason: d.Reason, Emergency: d.Emergency, Catalog: id,
		Command: d.Command, Parameters: d.Parameters, ReferenceTime: d.ReferenceTime,
	}
	if err := ctx.Err(); err != nil {
		return PopulationPlan{}, err
	}
	// Reject duplicates even among members excluded from a merge. Sorting
	// a copy also keeps the committed movements in fingerprint order.
	fingerprints := slices.Clone(d.Fingerprints)
	slices.SortFunc(fingerprints, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	for i := 1; i < len(fingerprints); i++ {
		if fingerprints[i-1] == fingerprints[i] {
			return PopulationPlan{}, ErrInvalid
		}
	}
	moves := make([]GroupMove, 0, len(fingerprints))
	err = s.run(false, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		plan.At, err = s.confirmationTime(tx)
		if err != nil {
			return err
		}
		plan.Issuers, _, err = s.active(tx)
		if err != nil {
			return err
		}
		current, err := s.populationBase(tx, plan)
		if err != nil {
			return err
		}
		plan.Dependencies, err = hashJSON("bigfoot/group-catalog/v1", current)
		if err != nil {
			return err
		}
		if d.Action != "configure" && plan.Dependencies != id || d.Action == "configure" && id == plan.Dependencies {
			return ErrConflict
		}
		if err = checkVersions(current, d.Catalog); err != nil {
			return err
		}
		if present(plan.Base.Digest) {
			prior, err := s.populationPlan(tx, plan.Base.Digest)
			if err != nil {
				return err
			}
			plan.PreviousMovement = prior.PreviousMovement
			if prior.Count > 0 {
				plan.PreviousMovement = plan.Base.Digest
			}
		}
		for _, fp := range fingerprints {
			if err := ctx.Err(); err != nil {
				return err
			}
			move, status, err := s.groupMove(tx, d.Base, d.Catalog, fp, d.Target, plan.At)
			if err != nil {
				return err
			}
			// Only a new merge selects the eligible members of whole groups.
			// Explicit selections and approved commitments remain all-or-nothing.
			if status != moveEligible && d.Action != "merge" {
				return ErrConflict
			}
			switch status {
			case moveEligible:
				moves = append(moves, move)
			case moveRevoked:
				plan.MergeExclusions.Revoked++
			case moveExpired:
				plan.MergeExclusions.Expired++
			case moveFuture:
				plan.MergeExclusions.Future++
			default:
				return ErrStore
			}
		}
		if d.Action == "merge" && len(moves) == 0 {
			return ErrMissing
		}
		return s.checkGroupDependencies(ctx, tx, current, d.Catalog, d.Base)
	})
	if err != nil {
		return PopulationPlan{}, err
	}
	plan.Count = uint64(len(moves))
	movement, err := s.stageMoves(ctx, moves)
	if err != nil {
		return PopulationPlan{}, err
	}
	plan.MovementRoot = movement.root()
	ref := plan.Fingerprint()
	if !present(ref) {
		return PopulationPlan{}, movement.finish(ErrInvalid)
	}
	staged, err := s.stageJSON(ctx, d.Catalog)
	if err != nil {
		return PopulationPlan{}, movement.finish(err)
	}
	err = s.decision(ctx, func(tx transaction) error {
		if _, err := s.populationBase(tx, plan); err != nil {
			return err
		}
		if err := staged.publish(tx, s.config.index("group-catalog", id[:])); err != nil {
			return err
		}
		if err := movement.publish(tx); err != nil {
			return err
		}
		return insert(tx, s.config.index("group-plan", ref[:]), plan)
	})
	if err = movement.finish(staged.finish(err)); err != nil {
		return PopulationPlan{}, err
	}
	return plan, nil
}

// checkGroupDependencies protects historical group references. Only a
// destructive group operation needs to visit existing receipts.
func (s *Store) checkGroupDependencies(ctx context.Context, tx transaction, current, next PopulationCatalog, base PopulationRevision) error {
	removed := map[uuid.UUID]bool{}
	for _, g := range current.Groups {
		v, err := next.group(g.ID)
		if err != nil || g.State != GroupArchived && v.State == GroupArchived {
			removed[g.ID] = err != nil
		}
	}
	if len(removed) == 0 {
		return nil
	}
	return tx.walkPrefix(s.config.index("receipt"), func(key, value []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var result Result
		if canonical(value, &result) != nil || sha256.Sum256(result.Leaf) != result.Fingerprint {
			return ErrStore
		}
		m, err := s.memberAt(tx, result.ID, base.Digest)
		if err != nil {
			return err
		}
		if removed[m.Assigned] || removed[m.Origin] {
			return ErrConflict
		}
		if _, ok := removed[m.Current]; ok {
			return ErrConflict
		}
		if _, ok := removed[m.Origin]; ok && m.Current != m.Origin {
			return ErrConflict
		}
		return nil
	})
}

// ApprovePopulation pins the exact proposal. Replacing any input requires
// a new digest and a separate approval.
func (s *Store) ApprovePopulation(ctx context.Context, ref Digest, actor string) error {
	if ctx == nil || !present(ref) || !groupText(actor) || s.importing {
		return ErrInvalid
	}
	return s.decision(ctx, func(tx transaction) error {
		plan, err := s.populationPlan(tx, ref)
		if err != nil {
			return err
		}
		if _, err = s.populationBase(tx, plan); err != nil {
			return err
		}
		if _, err = s.catalogAt(tx, ref); err != nil {
			return err
		}
		at, err := s.confirmationTime(tx)
		if err != nil {
			return err
		}
		if at.Before(plan.At) {
			return ErrConflict
		}
		key := s.config.index("group-approved", ref[:])
		old, err := read[PopulationApproval](tx, key)
		if err == nil && old.Actor == actor && old.Fingerprint == ref {
			return nil
		}
		if err != ErrMissing {
			return ErrConflict
		}
		return insert(tx, key, PopulationApproval{Fingerprint: ref, Actor: actor, At: at})
	})
}

// ActivatePopulation uses the existing issuer-policy exclusion and the
// registry's NoSQL decision transaction. The activation record is also
// the idempotent result following a lost response.
func (g *Guard) ActivatePopulation(ctx context.Context, s *Store, ref Digest, actor string) (PopulationRevision, error) {
	var out PopulationRevision
	if ctx == nil || !g.registered(s) || s.importing || !present(ref) || !groupText(actor) {
		return out, ErrInvalid
	}
	claims := make(resources)
	for _, domain := range g.domains {
		claims.add(1, true, "policy", domain[:])
	}
	ticket, err := g.acquire(ctx, claims.ordered(), false)
	if err != nil {
		return out, err
	}
	defer g.release(ticket)
	err = s.decision(ctx, func(tx transaction) error {
		out = PopulationRevision{}
		idx := s.config.index
		plan, err := s.populationPlan(tx, ref)
		if err != nil {
			return err
		}
		key := idx("group-activated", ref[:])
		done, err := read[PopulationActivation](tx, key)
		if err == nil {
			if done.Revision.Digest != ref || done.Revision.Number != plan.Base.Number+1 {
				return ErrStore
			}
			out = done.Revision
			return nil
		}
		if err != ErrMissing {
			return err
		}
		current, err := s.populationBase(tx, plan)
		if err != nil {
			return err
		}
		approved, err := read[PopulationApproval](tx, idx("group-approved", ref[:]))
		if err != nil || approved.Fingerprint != ref || !groupText(approved.Actor) || approved.At.Before(plan.At) {
			return ErrConflict
		}
		next, err := s.catalogAt(tx, ref)
		if err != nil {
			return err
		}
		base, err := hashJSON("bigfoot/group-catalog/v1", current)
		if err != nil || base != plan.Dependencies {
			return ErrConflict
		}
		if err = s.checkGroupDependencies(ctx, tx, current, next, plan.Base); err != nil {
			return err
		}
		at, err := s.confirmationTime(tx)
		if err != nil {
			return err
		}
		if at.Before(approved.At) {
			return ErrConflict
		}
		if plan.Count > 0 {
			var last GroupMove
			var n uint64
			_, err = s.visitMovementPage(ctx, tx, plan.MovementRoot, func(move GroupMove) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if n >= plan.Count || n > 0 && compareMove(last, move) >= 0 {
					return ErrStore
				}
				fresh, status, err := s.groupMove(tx, plan.Base, next, move.Fingerprint, move.To, at)
				if err != nil {
					return err
				}
				if status != moveEligible || fresh != move {
					return ErrConflict
				}
				n++
				last = move
				return nil
			})
			if err != nil {
				return err
			}
			if n != plan.Count {
				return ErrStore
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		out = PopulationRevision{Number: plan.Base.Number + 1, Digest: ref}
		if err = insert(tx, idx("group-version", number(out.Number)), ref); err != nil {
			return err
		}
		if err = insert(tx, key, PopulationActivation{Actor: actor, Revision: out, Approved: approved, At: at}); err != nil {
			return err
		}
		return write(tx, idx("group-head"), out)
	})
	if err != nil {
		return PopulationRevision{}, err
	}
	return out, nil
}
