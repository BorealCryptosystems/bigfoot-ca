// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestEngagementAppend(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, cut := range []string{"before-append", "after-append", "after-receipt"} {
			t.Run(cut, func(t *testing.T) {
				issuerSite, journal := initFixture(t, engine), initFixture(t, engine)
				s, other := issuerSite.open(t), journal.open(t)
				e := guardIssuer(t, s, issuerSite)
				g := guardOpen(t, s, other)
				r, tbs := plan(t, e, 22, "existing-evidence")
				der := sign(t, e, tbs)
				b := guardBinding(s, other)
				b.Class = TransactionalEffect
				b.Target = other.config.Site.Domain
				b.Payload = sha256.Sum256(der)
				id, err := s.Reserve(r)
				must(t, err)
				footprint := describeGuard(t, g, s, id, b)
				if _, err = g.CommitAppend(t.Context(), footprint, []byte("substitute")); err != ErrInvalid {
					t.Fatal("payload substitution", err)
				}
				if cut == "after-receipt" {
					_, err = g.CommitAppend(t.Context(), footprint, der)
					must(t, err)
				} else {
					ticket, err := g.engage(t.Context(), footprint)
					must(t, err)
					must(t, footprint.dispatch(t.Context()))
					if cut == "after-append" {
						must(t, footprint.appendEffect(t.Context(), der))
					}
					g.release(ticket)
				}
				must(t, s.Close())
				must(t, other.Close())
				s, other = issuerSite.open(t), journal.open(t)
				g = guardOpen(t, other, s)
				if cut != "after-receipt" {
					p := recovery(t, g, s, id)
					substituted := p
					substituted.Leaf = der
					if _, err = g.Reconcile(s, substituted); err != ErrInvalid {
						t.Fatal("accepted unobserved caller bytes", err)
					}
					first, err := g.Reconcile(s, p)
					must(t, err)
					second, err := g.Reconcile(s, p)
					must(t, err)
					if first != second {
						t.Fatal("second reconciliation changed observation")
					}
				}
				var count uint64
				must(t, other.run(false, func(tx transaction) error {
					var err error
					count, err = read[uint64](tx, other.config.index("effect-count", b.Provider[:]))
					if cut == "before-append" && err == ErrMissing {
						return nil
					}
					return err
				}))
				if cut == "before-append" {
					observeState(t, g, s, id, EffectRejected)
					if count != 0 {
						t.Fatal("append on recovery")
					}
				} else {
					observed := observeState(t, g, s, id, EffectIssued)
					original, err := s.Receipt(id)
					must(t, err)
					if !bytes.Equal(original.Leaf, der) || count != 1 {
						t.Fatal("wrong append payload or index")
					}
					must(t, other.run(false, func(tx transaction) error {
						ref, err := read[Digest](tx, other.config.index("effect-entry", b.Provider[:], number(1)))
						if err != nil || ref != observed.Commitment {
							return ErrStore
						}
						return nil
					}))
				}
				if _, err = g.CommitAppend(t.Context(), describeGuard(t, g, s, id, b), der); err != ErrConflict {
					t.Fatal("append replay", err)
				}
			})
		}
	})
}

func TestEngagementProviderIndependence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		b := guardBinding(s)
		b.Class = ProviderEffect
		r, _ := plan(t, e, 27, "late-signature")
		id, err := s.Reserve(r)
		must(t, err)
		f := describeGuard(t, g, s, id, b)
		_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return nil, ErrUncertain })
		if err != ErrUncertain {
			t.Fatal("late effect unresolved", err)
		}
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		other, body := plan(t, e, 28, "independent-intent")
		next, err := s.Reserve(other)
		must(t, err)
		footprint := describeGuard(t, g, s, next, b)
		_, err = g.Commit(t.Context(), footprint, func() ([]byte, error) { return guardSign(e, body) })
		must(t, err)
		observeState(t, g, s, next, EffectIssued)
		observeState(t, g, s, id, EffectUncertain)
		f = describeGuard(t, g, s, id, b)
		if _, err := g.Commit(t.Context(), f, func() ([]byte, error) {
			t.Fatal("replayed uncertain signature")
			return nil, nil
		}); err != ErrConflict {
			t.Fatal("uncertain operation reusable", err)
		}
	})
}
