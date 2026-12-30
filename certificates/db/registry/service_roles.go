// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// ReserveServiceRoles records public material that must never become a
// managed issuer, even after a listener restart. The service key and its
// optional dedicated online signer are separate from enrollment keys.
// Repeating an identical reservation is safe. No private material, names
// or certificate bytes are persisted. Failure never authorizes a signature.
func (g *Guard) ReserveServiceRoles(ctx context.Context, s *Store, expected Revision, leaf identity.PublicKey, signer *identity.PublicKey, enrollment []identity.PublicKey) error {
	return g.reserveRoles(ctx, s, expected, &leaf, signer, enrollment)
}

// ReserveEnrollmentKey permanently separates a new enrollment credential
// from every signing role. A failed subsequent admin write may leave a
// conservative reservation. It does not change an active credential.
func (g *Guard) ReserveEnrollmentKey(ctx context.Context, s *Store, expected Revision, key identity.PublicKey) error {
	return g.reserveRoles(ctx, s, expected, nil, nil, []identity.PublicKey{key})
}

func (g *Guard) reserveRoles(ctx context.Context, s *Store, expected Revision, leaf, signer *identity.PublicKey, enrollment []identity.PublicKey) error {
	if ctx == nil || !g.registered(s) || s.importing || !present(expected.Candidate) || len(enrollment) > MaxPlanBindings {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	roles := map[Digest]Digest{}
	claims := make(resources)
	for _, id := range g.domains {
		claims.add(1, false, "policy", id[:])
	}
	var parts []identity.PublicKey
	add := func(kind string, k identity.PublicKey) error {
		if len(k.RawDER()) == 0 {
			return ErrInvalid
		}
		for _, part := range guardParts(k) {
			d := roleDigest(part)
			if _, ok := roles[d]; ok {
				return ErrConflict
			}
			roles[d] = publicHash(struct {
				Kind     string
				Material Digest
			}{kind, d})
			claims.key(part, true)
			parts = append(parts, part)
		}
		return nil
	}
	if leaf != nil {
		if err := add("listener", *leaf); err != nil {
			return err
		}
	}
	if signer != nil {
		if err := add("listener-signer", *signer); err != nil {
			return err
		}
	}
	for _, key := range enrollment {
		if err := add("enrollment", key); err != nil {
			return err
		}
	}
	t, err := g.acquire(ctx, claims.ordered(), false)
	if err != nil {
		return err
	}
	defer g.release(t)
	for _, peer := range g.stores {
		if peer == s || g.shared {
			continue
		}
		if err := peer.run(false, func(tx transaction) error {
			return peer.checkServiceRoles(tx, parts, roles, false, false)
		}); err != nil {
			return err
		}
	}
	return s.run(true, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		head, _, err := s.active(tx)
		if err != nil {
			return err
		}
		if head != expected {
			return ErrConflict
		}
		if g.shared {
			return g.decisionPeers(s, tx, func(peer *Store, related transaction, _ int) error {
				return peer.checkServiceRoles(related, parts, roles, peer == s, peer == s && leaf == nil)
			})
		}
		return s.checkServiceRoles(tx, parts, roles, true, leaf == nil)
	})
}

func (s *Store) checkServiceRoles(tx transaction, parts []identity.PublicKey, roles map[Digest]Digest, local, fresh bool) error {
	for _, part := range parts {
		v, err := s.guard(tx, part)
		if err != nil {
			return err
		}
		if len(v.Owner) != 0 || v.Version != 0 {
			return ErrConflict
		}
		id := roleDigest(part)
		entry := s.config.index("managed-role", id[:])
		if !local {
			if err := requireAbsent(tx, entry); err != nil {
				return err
			}
			continue
		}
		kind := s.config.index("service-role", id[:])
		current, err := read[Digest](tx, kind)
		if err == ErrMissing {
			if err = insert(tx, kind, roles[id]); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if fresh || current != roles[id] {
			return ErrConflict
		}
		recorded, err := read[Digest](tx, entry)
		if err == ErrMissing {
			if err = insert(tx, entry, id); err != nil {
				return err
			}
		} else if err != nil || recorded != id {
			return ErrStore
		}
	}
	return nil
}
