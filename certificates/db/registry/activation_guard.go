// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Activation records contain public digests only. The grant and authority
// are part of the immutable proposal. Keep a record of all managed roles,
// including withdrawn material: retirement must not enable a role change.
type activationRecord struct {
	Revision     Revision
	Epoch        uint64
	Roles        []Digest
	Bindings     Digest
	Participants []stamp
	At           time.Time
}

func roleDigest(key identity.PublicKey) Digest { return sha256.Sum256(key.GuardMaterial()) }

func (p *activationPlan) collectRoles() error {
	seen := make(map[Digest]bool)
	for _, key := range p.input.OtherRoles {
		if len(key.RawDER()) == 0 {
			return ErrInvalid
		}
		for _, part := range guardParts(key) {
			id := roleDigest(part)
			if seen[id] {
				return ErrConflict
			}
			seen[id] = true
			p.roles = append(p.roles, id)
		}
	}
	slices.SortFunc(p.roles, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	return nil
}

func (p *activationPlan) claims(exclusive bool) resources {
	claims := make(resources)
	for _, id := range p.g.domains {
		claims.add(1, exclusive, "policy", id[:])
	}
	local := p.s.config.Site.Domain
	for _, issuer := range p.proposal.Spec.Issuers {
		id := issuer.Path.Generation
		claims.add(2, false, "generation", local[:], id[:])
		claims.add(2, false, "version", local[:], issuer.Path.Version[:])
		claims.add(2, false, "path", local[:], issuer.Path.Chain[:])
		for _, key := range p.checked[id].keys {
			for _, part := range guardParts(key) {
				claims.key(part, false)
			}
		}
		if present(issuer.CRLScope) {
			claims.add(4, exclusive, "publication", local[:], issuer.CRLScope[:])
		}
	}
	for _, key := range p.input.OtherRoles {
		for _, part := range guardParts(key) {
			claims.key(part, false)
		}
	}
	return claims
}

// A v1 record pins the actual provider. A portable token pins the approved
// provider class and key through the shared reference, independently of the
// local device address. Separate the two encodings even when Provider and
// KeyRef happen to be equal. Nothing changes the local handle in p.signers.
func (p *activationPlan) bindingDigest() Digest {
	type binding struct {
		Path     Path
		KeyRef   Digest
		Provider Digest
	}
	out := make([]binding, 0, len(p.signers))
	for _, v := range p.proposal.Spec.Issuers {
		if b, ok := p.signers[v.Path.Generation]; ok {
			provider := b.Provider
			if b.PortableToken {
				provider = publicHash(struct{ TokenIdentityV2 Digest }{b.KeyRef})
			}
			out = append(out, binding{Path: b.Path, KeyRef: b.KeyRef, Provider: provider})
		}
	}
	return publicHash(out)
}

func (s *Store) activationRecord(tx transaction, head Revision) (activationRecord, error) {
	idx := s.config.index
	record, err := read[activationRecord](tx, idx("activation-record", number(head.Number)))
	if err != nil || record.Revision != head || record.Epoch == 0 || record.Epoch > s.Epoch() || record.At.IsZero() || !present(record.Bindings) || len(record.Roles) > 3*MaxPlanBindings {
		return activationRecord{}, ErrStore
	}
	hash, err := read[Digest](tx, idx("activation-seal", number(head.Number)))
	if err != nil || hash != publicHash(record) {
		return activationRecord{}, ErrStore
	}
	for _, role := range record.Roles {
		found, err := read[Digest](tx, idx("managed-role", role[:]))
		if err != nil || found != role {
			return activationRecord{}, ErrStore
		}
	}
	return record, nil
}

func (p *activationPlan) checkPeer(peer *Store, tx transaction, want stamp) error {
	if !p.g.registered(peer) {
		return ErrClosed
	}
	if err := p.g.checkDomains(peer, tx); err != nil {
		return err
	}
	head, current, err := peer.active(tx)
	if err != nil {
		return err
	}
	if head != want.Revision || want.Domain != peer.config.Site.Domain || want.Epoch != peer.Epoch() || want.Authority != peer.AuthorityID() {
		return ErrConflict
	}
	if present(head.Candidate) {
		if !exactDomains(p.g.domains, current.Participants) {
			return ErrConflict
		}
		record, err := peer.activationRecord(tx, head)
		if err != nil {
			return err
		}
		if peer == p.s && (p.mode == reopenPlan || p.mode == publisherPlan) && (!slices.Equal(record.Roles, p.roles) || record.Bindings != p.bindingDigest()) {
			return ErrConflict
		}
	}
	for _, issuer := range p.proposal.Spec.Issuers {
		id := issuer.Path.Generation
		path := p.checked[id]
		for i, key := range path.keys {
			for _, part := range guardParts(key) {
				v, err := peer.guard(tx, part)
				if err != nil {
					return err
				}
				if v.Version != 0 && issuer.State != decision.Retired {
					return ErrConflict
				}
				if len(v.Owner) == 0 && v.Count > 0 || len(v.Owner) > 0 && !bytes.Equal(v.Owner, key.Canonical()) {
					return ErrConflict
				}
				if peer == p.s && len(v.Owner) == 0 {
					return ErrStore
				}
				if peer != p.s && i == len(path.keys)-1 && len(v.Owner) > 0 {
					return ErrConflict
				}
				hash := roleDigest(part)
				if err = requireAbsent(tx, peer.config.index("managed-role", hash[:])); err != nil {
					return err
				}
			}
		}
	}
	for _, key := range p.input.OtherRoles {
		for _, part := range guardParts(key) {
			v, err := peer.guard(tx, part)
			if err != nil {
				return err
			}
			if len(v.Owner) > 0 || v.Version != 0 {
				return ErrConflict
			}
			if peer != p.s {
				hash := roleDigest(part)
				if err = requireAbsent(tx, peer.config.index("managed-role", hash[:])); err != nil {
					return err
				}
			}
		}
	}
	if peer != p.s {
		return nil
	}
	now, err := peer.referenceTime(p.started)
	if err != nil {
		return err
	}
	if p.mode == reopenPlan || p.mode == publisherPlan {
		for _, v := range current.Spec.Issuers {
			if v.State != decision.Retired && v.State != decision.Prepared {
				if err := peer.checkDNAuthority(tx, v.Path.Generation); err != nil {
					return err
				}
				if err := p.reopenScope(tx, v); err != nil {
					return err
				}
			}
			if p.mode == publisherPlan && v.State != decision.Retired {
				v.State = decision.RevocationOnly
			}
			if err = peer.recheckIssuer(tx, v, p.checked[v.Path.Generation], now); err != nil {
				return err
			}
		}
		return p.recheckLists(tx, now)
	}
	for _, v := range p.proposal.Spec.Issuers {
		prev := current.issuer(v.Path.Generation)
		if prev == v && current.Policy == p.proposal.Policy && reflect.DeepEqual(current.Spec.Bindings, p.proposal.Spec.Bindings) {
			continue
		}
		if err := peer.checkOutstanding(tx, v.Path.Generation); err != nil {
			return err
		}
	}
	if err = peer.checkRevision(tx, p.proposal, p.input.Candidate, p.checked, now); err != nil {
		return err
	}
	return p.recheckLists(tx, now)
}

// After all slow work has finished, pin the other owners' short mutations
// while checking their snapshots. Never wait for an engine writer with the
// guard held. The sole write transaction belongs to the target authority.
func (p *activationPlan) finish(ctx context.Context) (headResult Revision, outErr error) {
	var document *preparedObject
	if p.mode == activatePlan && len(p.input.PolicyDocument) > 0 {
		var err error
		document, err = p.s.stageBytes(ctx, p.input.PolicyDocument)
		if err != nil {
			return Revision{}, err
		}
		defer func() { outErr = document.finish(outErr) }()
	}

	t, err := p.g.acquire(ctx, p.claims(true).ordered(), false)
	if err != nil {
		return Revision{}, err
	}
	defer p.g.release(t)
	for _, peer := range p.g.stores {
		if peer != p.s && !p.g.shared {
			if !peer.writer.TryLock() {
				return Revision{}, ErrBusy
			}
			defer peer.writer.Unlock()
		}
	}
	var local stamp
	for i, peer := range p.g.stores {
		if peer == p.s {
			local = p.peers[i]
			continue
		}
		if p.g.shared {
			continue
		}
		if err := peer.run(false, func(tx transaction) error { return p.checkPeer(peer, tx, p.peers[i]) }); err != nil {
			return Revision{}, err
		}
	}
	head := p.input.Expected
	// Only the storage decision is repeatable after NoSQL has confirmed
	// a full rollback. Proofs, provider calls and uncertain commits are
	// never replayed. Recheck every condition on a fresh snapshot.
	decide := func(tx transaction) error {
		head = p.input.Expected
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.g.shared {
			if err := p.g.decisionPeers(p.s, tx, func(peer *Store, related transaction, i int) error {
				return p.checkPeer(peer, related, p.peers[i])
			}); err != nil {
				return err
			}
		} else if err := p.checkPeer(p.s, tx, local); err != nil {
			return err
		}
		var input io.Reader
		if len(p.input.PolicyDocument) > 0 {
			input = bytes.NewReader(p.input.PolicyDocument)
		} else {
			var err error
			input, _, err = openObject(tx, p.s.config.index("policy-document", p.proposal.Policy[:]))
			if err != nil && err != ErrMissing {
				return err
			}
			if err == ErrMissing && present(p.input.Expected.Candidate) {
				prior, err := p.s.proposal(tx, p.input.Expected.Candidate)
				if err != nil {
					return err
				}
				if _, err := tx.get(p.s.config.index("policy-document", prior.Policy[:])); err != ErrMissing {
					return ErrConflict
				}
			}
		}
		if input != nil {
			at, err := p.s.referenceTime(p.started)
			if err != nil {
				return err
			}
			if err := p.s.coverageFromReader(ctx, tx, p.proposal, input, at); err != nil {
				return err
			}
		}
		if p.mode == prepareReplicaPlan {
			if err := ctx.Err(); err != nil {
				return err
			}
			return p.confirmReplica(tx)
		}
		if p.mode != activatePlan {
			return ctx.Err()
		}
		if err := p.checkReplicas(tx); err != nil {
			return err
		}
		if document != nil {
			if err := document.publish(tx, p.s.config.index("policy-document", p.proposal.Policy[:])); err != nil {
				return err
			}
		}
		ref := p.input.Candidate
		if _, err := p.s.proposal(tx, ref); err != nil {
			return err
		}
		now, err := p.s.referenceTime(p.started)
		if err != nil {
			return err
		}
		if err := p.adoptPaths(tx); err != nil {
			return err
		}
		for _, v := range p.proposal.Spec.Issuers {
			if transfer, ok := p.transfers[v.Path.Generation]; ok {
				if err := p.s.activateContinuity(tx, p.proposal, v, ref, now, transfer); err != nil {
					return err
				}
			}
		}
		idx := p.s.config.index
		for _, role := range p.roles {
			entry := idx("managed-role", role[:])
			d, err := read[Digest](tx, entry)
			if err == ErrMissing {
				if err = insert(tx, entry, role); err != nil {
					return err
				}
			} else if err != nil || d != role {
				return ErrStore
			}
		}
		head = Revision{Number: head.Number + 1, Candidate: ref}
		record := activationRecord{Revision: head, Epoch: p.s.Epoch(), Roles: p.roles, Bindings: p.bindingDigest(), Participants: p.peers, At: now}
		n := number(head.Number)
		if err = insert(tx, idx("activation-record", n), record); err != nil {
			return err
		}
		if err = insert(tx, idx("activation-seal", n), publicHash(record)); err != nil {
			return err
		}
		if err = insert(tx, idx("activation", n), ref); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		return write(tx, idx("active-revision"), head)
	}
	if p.g.shared && p.mode == activatePlan && p.proposal.Plan != nil {
		err = p.s.decision(ctx, decide)
	} else {
		err = p.s.run(p.mode == activatePlan || p.mode == prepareReplicaPlan, decide)
	}
	if err != nil {
		return Revision{}, err
	}
	return head, nil
}
