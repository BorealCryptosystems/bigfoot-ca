// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func currentList(der []byte, at time.Time) bool {
	list, err := x509.ParseRevocationList(der)
	return err == nil && !list.ThisUpdate.After(at) && at.Before(list.NextUpdate)
}

// ReadbackCRL is restricted to the authorized publication adapter. It
// supports checking the exact staged bytes in a recovery hold, independently
// of public distribution. Only a matching, registered URL is admissible.
func (g *Guard) ReadbackCRL(s *Store, a PublicationAuthorization, rawURL string) ([]byte, error) {
	p, err := g.preparePublication(s, a)
	if err != nil {
		return nil, err
	}
	if p.continuity {
		return p.readContinuity(context.Background(), rawURL)
	}
	if !slices.Contains(p.scope.urls(), rawURL) {
		return nil, ErrConflict
	}
	r := a.Reservation
	der, err := s.stagedCRL(r, p.start, true)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(der)
	_, err = p.admit(context.Background(), false, false, func(tx transaction) error {
		h, err := s.crlPending(tx, r)
		if err != nil {
			return err
		}
		if h.Staged != hash || !currentList(der, s.now().UTC()) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return der, nil
}

// ConfirmCRL requires a fresh and identical response at every URL, with
// the original authenticated mandate. Neither a newer sequence nor a lost
// acknowledgement permits a second signing call at the same number.
func (g *Guard) ConfirmCRL(ctx context.Context, s *Store, a PublicationAuthorization, observed map[string][]byte) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := g.preparePublication(s, a)
	if err != nil {
		return err
	}
	if p.continuity {
		return p.confirmContinuity(ctx, observed)
	}
	r := a.Reservation
	der, err := s.stagedCRL(r, p.start, true)
	if err != nil {
		return err
	}
	if err = matchObserved(p.scope, observed, der); err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return ErrStore
	}
	hash := sha256.Sum256(der)
	_, err = p.admit(ctx, false, true, func(tx transaction) error {
		now := s.now().UTC()
		if list.ThisUpdate.After(now) || !now.Before(list.NextUpdate) {
			return ErrConflict
		}
		return s.confirmCRL(tx, r, hash, list, p.hash)
	})
	return err
}

// DistributionCRL resolves one public URL without a fallback. In ordinary
// operation a verified staged list is visible for readback before coverage
// can be confirmed. During recovery only authenticated readback is allowed.
func (g *Guard) DistributionCRL(s *Store, rawURL string) ([]byte, error) {
	if !g.registered(s) {
		return nil, ErrInvalid
	}
	if s.recovering() {
		return nil, ErrConflict
	}
	scope, err := s.CRLForURL(rawURL)
	if err != nil {
		return nil, err
	}
	h, err := s.CRLStatus(scope)
	if err != nil {
		return nil, err
	}
	if h.Phase != CRLOpen {
		return nil, ErrConflict
	}
	now := s.now().UTC()
	var der []byte
	if present(h.Staged) {
		der, err = s.stagedCRL(*h.Pending, now, true)
	} else {
		der, err = s.PublishedCRL(scope, now)
	}
	if err != nil {
		return nil, err
	}
	owner := h.Published.Owner
	if present(h.Staged) {
		owner = h.Policy.Owner
	}
	c, err := s.LoadPath(owner)
	if err != nil {
		return nil, err
	}
	claims := make(resources)
	claims.add(4, false, "publication", s.config.Site.Domain[:], scope[:])
	for _, domain := range g.domains {
		claims.add(1, false, "policy", domain[:])
	}
	keys, err := publicationKeys(c, claims)
	if err != nil {
		return nil, err
	}
	t, err := g.acquire(context.Background(), claims.ordered(), false)
	if err != nil {
		return nil, err
	}
	defer g.release(t)
	for _, peer := range g.stores {
		err = peer.run(false, func(tx transaction) error {
			if err := g.checkDomains(peer, tx); err != nil {
				return err
			}
			for _, key := range keys {
				state, err := peer.keyStatus(tx, key)
				if err != nil {
					return err
				}
				if state.Blocked {
					return ErrConflict
				}
			}
			if peer != s {
				return nil
			}
			current, err := s.crlHead(tx, scope)
			if err != nil {
				return err
			}
			if current.Term != h.Term || current.Phase != CRLOpen || current.Staged != h.Staged || current.Published != h.Published ||
				current.Policy.Owner != h.Policy.Owner || !currentList(der, s.now().UTC()) {
				return ErrConflict
			}
			if present(current.Staged) {
				if _, err = s.crlPending(tx, *current.Pending); err != nil {
					return err
				}
			}
			if err := s.checkDistributionOwner(tx, owner, scope); err != nil {
				return err
			}
			return s.crlKey(tx, owner)
		})
		if err != nil {
			return nil, err
		}
	}
	return der, nil
}

func publicationKeys(c Chain, claims resources) ([]identity.PublicKey, error) {
	keys := make([]identity.PublicKey, 0, len(c.DER))
	for _, der := range c.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrStore
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return nil, ErrStore
		}
		for _, part := range guardParts(key) {
			claims.key(part, false)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// CheckPublicationEvidence revalidates the complete current local list and
// all decisions before an activation. The transaction check below must be
// repeated under the activation fence to exclude a concurrent change.
func (s *Store) CheckPublicationEvidence(scope Digest) error {
	if _, err := s.PublishedCRL(scope, s.now().UTC()); err != nil {
		return err
	}
	return s.run(false, func(tx transaction) error { return s.checkPublicationEvidence(tx, scope, s.now().UTC()) })
}

func (s *Store) checkPublicationEvidence(tx transaction, scope Digest, at time.Time) error {
	h, err := s.crlHead(tx, scope)
	if err != nil {
		return err
	}
	pub := h.Published
	if h.Phase != CRLOpen || h.Pending != nil || pub.Number == "" || pub.Number != h.Reserved && !s.isolatedDebit(tx, h) || pub.Owner.Generation != h.Policy.Owner.Generation || pub.Covered != h.Sequence {
		return ErrConflict
	}
	if pub.Owner != h.Policy.Owner {
		if err := s.crlKey(tx, h.Policy.Owner); err != nil {
			return err
		}
	}
	return s.checkConfirmedPublication(tx, h, at)
}

// The caller checks whether an isolated successor may have consumed a higher number.
func (s *Store) checkConfirmedPublication(tx transaction, h CRLStatus, at time.Time) error {
	scope, pub := h.Scope, h.Published
	n := []byte(pub.Number)
	proof, err := read[CRLProof](tx, s.config.index("crl-proof", scope[:], n))
	if err != nil || proof != pub {
		return ErrStore
	}
	r, err := read[CRLReservation](tx, s.config.index("crl-reservation", scope[:], n))
	if err != nil || publicHash(r) != pub.Reservation || r.Scope != scope || r.Term != h.Term || r.Owner != pub.Owner || r.Number != pub.Number || r.Epoch != s.Epoch() || r.Sequence != pub.Covered || r.Decisions != h.Decisions {
		return ErrStore
	}
	hash, err := read[Digest](tx, s.config.index("crl-authorization", scope[:], n))
	if err != nil || !present(hash) || hash != pub.Authorization {
		return ErrConflict
	}
	der, err := s.loadList(tx, pub.Fingerprint)
	if err != nil || sha256.Sum256(der) != pub.Fingerprint {
		return ErrStore
	}
	if !currentList(der, at) {
		return ErrConflict
	}
	return s.crlKey(tx, pub.Owner)
}

// SuspendPublication is a local recovery operation. The trusted operator
// adapter authenticates the actor and checks its recovery permission first.
func (g *Guard) SuspendPublication(ctx context.Context, s *Store, ref Digest, expectedTerm uint64, attempt uuid.UUID, actor Digest) error {
	return g.recoverPublication(ctx, s, ref, actor, func() error { return s.suspendCRL(ref, expectedTerm, attempt, actor) })
}

// ReconcilePublication accepts an authenticated inventory and positive proof
// of exclusion. It permits only a higher number, never an immediate reopen.
func (g *Guard) ReconcilePublication(ctx context.Context, s *Store, p CRLRecovery, actor Digest) error {
	return g.recoverPublication(ctx, s, p.Final.Scope, actor, func() error { return s.reconcileCRL(p, actor) })
}

func (g *Guard) recoverPublication(ctx context.Context, s *Store, ref, actor Digest, apply func() error) error {
	if ctx == nil || !g.registered(s) || !present(actor) || !present(ref) {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	claims := make(resources)
	claims.add(1, false, "policy", s.config.Site.Domain[:])
	claims.add(4, true, "publication", s.config.Site.Domain[:], ref[:])
	return g.priorityContext(ctx, claims, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.run(false, func(tx transaction) error { return g.checkDomains(s, tx) }); err != nil {
			return err
		}
		return apply()
	})
}
