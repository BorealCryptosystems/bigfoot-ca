// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"

	"github.com/google/uuid"
)

// WithProvider serializes local opening and possession checks against live
// operations on the same shared provider. Install the complete guard before
// opening shared devices, including after a restart. This is a resource
// claim only. It never authorizes issuance or publication. The callback
// must not reacquire a guard, open transactions or start background work.
func (s *Store) WithProvider(ctx context.Context, provider Digest, open func() error) error {
	if ctx == nil || s == nil || !present(provider) || open == nil {
		return ErrInvalid
	}
	g := s.effects.Load()
	if !g.registered(s) {
		return ErrClosed
	}
	claims := make(resources)
	claims.add(5, true, "handle", provider[:])
	t, err := g.acquire(ctx, claims.ordered(), false)
	if err != nil {
		return err
	}
	defer g.release(t)
	for _, peer := range g.stores {
		if !g.registered(peer) {
			return ErrClosed
		}
		if err := peer.run(false, func(tx transaction) error {
			if err := g.checkDomains(peer, tx); err != nil {
				return err
			}
			if err := peer.checkEffectProvider(tx, provider, uuid.Nil); err != nil {
				return err
			}
			return peer.checkCRLProvider(tx, provider)
		}); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return open()
}
