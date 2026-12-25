// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Keep the authenticated references and a bounded commitment to the
// observations, not a second copy of every list in a metadata record.
type restoreApproval struct {
	Attempt      uuid.UUID
	Inventory    Digest
	FinalSeal    Digest
	Coverage     Digest
	Confirmation Digest
	Actor        Digest
	Exclusion    Digest
	PeerEvidence map[uuid.UUID]Digest
	Observations Digest
	At           time.Time
}

func (p RestoreProof) approval(f FrozenInventory, l RecoveryLimits) (restoreApproval, error) {
	var none restoreApproval
	last := p.Final
	if !validID(p.Attempt) || !f.valid(l) || f.Digest() != p.Inventory ||
		!last.valid(l) || last.Digest() != p.FinalSeal || p.At.IsZero() || !present(p.Actor) ||
		!present(p.Coverage) || !present(p.Confirmation) || !present(p.Exclusion) ||
		len(p.Observations) > l.MaxFiles || len(p.PeerEvidence) != len(f.Domains)-1 {
		return none, ErrInvalid
	}
	if f.Config != last.Config || f.Revision != last.Revision || f.AuthorityFacts != last.AuthorityFacts ||
		f.Ancillary != last.Ancillary || f.Blocks != last.Blocks || f.BlockHistory != last.BlockHistory ||
		!slices.Equal(f.Domains, last.Domains) || !slices.Equal(f.Open, last.Open) ||
		len(f.Scopes) != len(last.Scopes) || last.Rows < f.Rows ||
		f.Ledger == last.Ledger && p.Inventory != p.FinalSeal {
		return none, ErrConflict
	}
	for _, domain := range f.Domains {
		if domain != f.Config.Site.Domain && !present(p.PeerEvidence[domain]) {
			return none, ErrConflict
		}
	}
	for n, old := range f.Scopes {
		current := last.Scopes[n]
		if _, err := current.NextNumber(); err != nil {
			return none, err
		}
		if old.Scope != current.Scope || old.Owner != current.Owner || old.Term > current.Term ||
			!validCounter(current.Term+1) || current.Sequence != old.Sequence ||
			current.Decisions != old.Decisions || crlLess(current.Reserved, old.Reserved) ||
			crlLess(current.Published.Number, old.Published.Number) ||
			current.Published.Number == old.Published.Number && current.Published != old.Published ||
			current.Published != (CRLProof{}) && (!validSerial(current.Published.Number) ||
				!present(current.Published.Fingerprint) || current.Published.Owner.Generation != old.Owner.Generation ||
				current.Published.Covered > current.Sequence || crlLess(current.Reserved, current.Published.Number)) ||
			present(current.Staged) && !present(current.Pending) ||
			present(current.Pending) && (!crlLess(current.Published.Number, current.Reserved) || current.Phase == CRLSuspended) {
			return none, ErrConflict
		}
	}
	budget := l.MaxBytes
	digest := sha256.New()
	for _, o := range p.Observations {
		if len(o.DER) == 0 || len(o.DER) > composite.MaxCompositeCRLDERBytes ||
			int64(len(o.DER)) > budget || !present(o.Scope) || o.URL != "" && !crlURL(o.URL) {
			return none, ErrInvalid
		}
		budget -= int64(len(o.DER))
		url, fp := sha256.Sum256([]byte(o.URL)), sha256.Sum256(o.DER)
		digest.Write(o.Scope[:])
		digest.Write(url[:])
		digest.Write(fp[:])
	}
	return restoreApproval{
		Attempt: p.Attempt, Inventory: p.Inventory, FinalSeal: p.FinalSeal, Actor: p.Actor,
		Coverage: p.Coverage, Confirmation: p.Confirmation, Exclusion: p.Exclusion,
		Observations: Digest(digest.Sum(nil)), PeerEvidence: p.PeerEvidence, At: p.At.UTC(),
	}, nil
}

type historicalKey struct {
	Scope  Digest
	Number string
}

// Verify the exact historical owner, IDP and journal prefix at thisUpdate.
// This allows expired evidence without treating it as current publication.
func (s *Store) historicalList(h CRLStatus, bound FrozenScope, der []byte, at time.Time, seen map[historicalKey]Digest) error {
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.Number == nil || list.Number.Sign() < 0 || list.Number.BitLen() > 159 ||
		list.ThisUpdate.After(at) || uint64(len(list.RevokedCertificateEntries)) > h.Sequence {
		return ErrInvalid
	}
	n := list.Number.String()
	if n == "0" && !present(s.config.Site.Source) || n != "0" && crlLess(bound.Reserved, n) {
		return ErrConflict
	}
	key := historicalKey{h.Scope, n}
	fp := sha256.Sum256(der)
	if previous, ok := seen[key]; ok && previous != fp {
		return ErrConflict
	}
	r := CRLReservation{
		Scope: h.Scope, Owner: h.Policy.Owner, Number: n,
		Sequence: uint64(len(list.RevokedCertificateEntries)), TBSHash: sha256.Sum256(list.RawTBSRevocationList),
	}
	var prior CRLProof
	err = s.run(false, func(tx transaction) error {
		var e error
		prior, e = read[CRLProof](tx, s.config.index("crl-proof", h.Scope[:], []byte(n)))
		if e == ErrMissing {
			return nil
		}
		return e
	})
	if err != nil {
		return err
	}
	for _, published := range []CRLProof{prior, h.Published, bound.Published} {
		if published.Number != n {
			continue
		}
		if published.Fingerprint != fp || !published.ThisUpdate.Equal(list.ThisUpdate) ||
			!published.NextUpdate.Equal(list.NextUpdate) || published.Covered != r.Sequence ||
			published.Owner.Generation != h.Policy.Owner.Generation && !s.historicalMember(h, published.Owner.Generation) {
			return ErrConflict
		}
		r.Owner = published.Owner
	}
	if r.Sequence > 0 {
		page, err := s.CRLDecisions(h.Scope, h.Sequence, r.Sequence-1, 1)
		if err != nil || len(page) != 1 {
			return ErrStore
		}
		r.Decisions, err = page[0].digest()
		if err != nil {
			return err
		}
	}
	if err = s.verifyCRL(h.Policy, r, der, list.ThisUpdate); err != nil {
		return err
	}
	seen[key] = fp
	return nil
}

func (s *Store) verifyHistory(ctx context.Context, p RestoreProof) error {
	observations := make(map[Digest][]HistoricalList)
	for _, o := range p.Observations {
		observations[o.Scope] = append(observations[o.Scope], o)
	}
	seen := make(map[historicalKey]Digest)
	for _, bound := range p.Final.Scopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := s.CRLStatus(bound.Scope)
		if err != nil {
			return err
		}
		if present(s.config.Site.Source) {
			der, err := s.ImportedList(h.Scope)
			if err == nil {
				if err = s.historicalList(h, bound, der, p.At, seen); err != nil {
					return err
				}
			} else if err != ErrMissing {
				return err
			}
		}
		for _, fp := range []Digest{h.Staged, h.Published.Fingerprint} {
			if !present(fp) {
				continue
			}
			var der []byte
			err = s.run(false, func(tx transaction) error {
				var err error
				der, err = s.loadList(tx, fp)
				return err
			})
			if err != nil {
				return err
			}
			if err = s.historicalList(h, bound, der, p.At, seen); err != nil {
				return err
			}
		}
		for _, o := range observations[h.Scope] {
			if err := ctx.Err(); err != nil {
				return err
			}
			if o.URL != "" && !slices.Contains(h.Policy.urls(), o.URL) {
				return ErrConflict
			}
			if err = s.historicalList(h, bound, o.DER, p.At, seen); err != nil {
				return err
			}
		}
		delete(observations, h.Scope)
		if present(bound.Published.Fingerprint) && seen[historicalKey{h.Scope, bound.Published.Number}] != bound.Published.Fingerprint ||
			present(bound.Staged) && seen[historicalKey{h.Scope, bound.Reserved}] != bound.Staged {
			return ErrConflict
		}
	}
	if len(observations) != 0 {
		return ErrConflict
	}
	return nil
}

func (s *Store) historicalMember(h CRLStatus, id uuid.UUID) bool {
	return s.run(false, func(tx transaction) error {
		if !s.scopeMember(tx, h, id) {
			return ErrConflict
		}
		return nil
	}) == nil
}
