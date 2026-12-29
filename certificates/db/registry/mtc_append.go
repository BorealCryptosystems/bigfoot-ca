// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// CheckMTCJournal checks the fixed participant before attaching an issuer.
// This read-only preflight grants no append right; WithMTCAppend repeats the
// durable checks while holding the required local key exclusions.
func (g *Guard) CheckMTCJournal(ctx context.Context, domain uuid.UUID) error {
	if g == nil || ctx == nil || domain == uuid.Nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	if closed {
		return ErrClosed
	}
	found := false
	for _, participant := range g.mtc {
		found = found || participant.identity.Domain == domain
	}
	if !found {
		return ErrMissing
	}
	for _, peer := range g.stores {
		if peer.effects.Load() != g {
			return ErrClosed
		}
		if err := peer.run(false, func(tx transaction) error {
			return g.checkDomains(peer, tx)
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// WithMTCAppend protects one journal append with the same process-local key
// exclusion used by revocation. The journal must be an installed participant.
// Authorization and proof of possession precede this call. appendEntry must
// only perform the nosql append; it must not sign, call a signer service, acquire a
// second guard ticket, or mutate a participating registry. No transaction is
// held across the callback and no persistent coordination record is created.
// A shared-store journal must additionally enforce its own writer/session checks.
// An error from appendEntry is returned unchanged, including an uncertain
// commit. This method never repeats the callback or authorizes a replay.
func (g *Guard) WithMTCAppend(ctx context.Context, domain uuid.UUID, subject identity.PublicKey, appendEntry func() error) error {
	return g.withMTCPublication(ctx, domain, subject, appendEntry)
}

// WithMTCCompletion rechecks the subject and cosigner roles before recording
// the first completed certificate. The callback may only persist that local
// public result; it must not sign, call a service or acquire another guard.
// The existing key exclusion orders this write with a local compromise block.
// Historical reads do not use this method and never create another result.
func (g *Guard) WithMTCCompletion(ctx context.Context, domain uuid.UUID, subject identity.PublicKey, complete func() error) error {
	return g.withMTCPublication(ctx, domain, subject, complete)
}

func (g *Guard) withMTCPublication(ctx context.Context, domain uuid.UUID, subject identity.PublicKey, publish func() error) error {
	if g == nil || ctx == nil || domain == uuid.Nil || publish == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := identity.ParseSPKI(subject.RawDER())
	if err != nil {
		return ErrInvalid
	}
	var participant *mtcParticipant
	for i := range g.mtc {
		if g.mtc[i].identity.Domain == domain {
			participant = &g.mtc[i]
			break
		}
	}
	if participant == nil {
		return ErrMissing
	}
	claims := make(resources)
	for _, id := range g.domains {
		claims.add(1, false, "policy", id[:])
	}
	for _, public := range []identity.PublicKey{participant.identity.CA, participant.identity.Mirror, key} {
		for _, part := range guardParts(public) {
			claims.key(part, false)
		}
	}
	ticket, err := g.acquire(ctx, claims.ordered(), false)
	if err != nil {
		return err
	}
	defer g.release(ticket)
	for _, peer := range g.stores {
		if peer.effects.Load() != g {
			return ErrClosed
		}
		if err := peer.run(false, func(tx transaction) error {
			if err := g.checkDomains(peer, tx); err != nil {
				return err
			}
			if err := g.bindMTC(peer, tx, false, false); err != nil {
				return err
			}
			for _, part := range guardParts(key) {
				role := roleDigest(part)
				if err := requireAbsent(tx, peer.config.index("managed-role", role[:])); err != nil {
					return err
				}
				status, err := peer.guard(tx, part)
				if err != nil {
					return err
				}
				if len(status.Owner) != 0 || status.Version != 0 {
					return ErrConflict
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return publish()
}
