// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
)

func deliveryFixture(t *testing.T, g *Guard, s *Store, e issuer) (Request, Result) {
	t.Helper()
	r, tbs := plan(t, e, 93, "release")
	id, err := s.Reserve(r)
	must(t, err)
	f := describeGuard(t, g, s, id, guardBinding(s))
	_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return guardSign(e, tbs) })
	must(t, err)
	out, err := s.Receipt(id)
	must(t, err)
	return r, out
}

func TestGuardDeliveryTerminal(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		r, leaf := deliveryFixture(t, g, s, e)
		// A premature attempt cannot release the leaf, but is not an incident.
		before := observeState(t, g, s, leaf.ID, EffectIssued)
		s.now = func() time.Time { return clock().Add(-2 * time.Minute) }
		if out, err := g.Deliver(t.Context(), s, leaf.ID, r.Principal); err != ErrConflict || len(out.Leaf) > 0 {
			t.Fatal("early release", err)
		}
		if got := observeState(t, g, s, leaf.ID, EffectIssued); got != before {
			t.Error("temporary refusal changed the release state")
		}
		s.now = clock
		out, err := g.Deliver(t.Context(), s, leaf.ID, r.Principal)
		must(t, err)
		if !bytes.Equal(out.Leaf, leaf.Leaf) {
			t.Fatal("changed certificate")
		}

		// Confirmed expiry is a terminal refusal. Even a subsequent clock
		// rollback and an owner restart must not reopen the release state.
		s.now = func() time.Time { return clock().Add(2 * time.Minute) }
		if out, err = g.Deliver(t.Context(), s, leaf.ID, r.Principal); err != ErrConflict || len(out.Leaf) > 0 {
			t.Fatal("expired release", err)
		}
		stopped := observeState(t, g, s, leaf.ID, EffectIssued)
		if stopped.Delivery != DeliverySuspended {
			t.Fatal("missing terminal suspension")
		}
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		if out, err = g.Deliver(t.Context(), s, leaf.ID, r.Principal); err != ErrConflict || len(out.Leaf) > 0 {
			t.Fatal("suspended release reopened", err)
		}
		if got := observeState(t, g, s, leaf.ID, EffectIssued); got != stopped {
			t.Fatal("terminal record changed")
		}
		historical, err := s.Receipt(leaf.ID)
		must(t, err)
		if !bytes.Equal(historical.Leaf, leaf.Leaf) {
			t.Fatal("historical effect lost")
		}
	})
}

func TestGuardDeliveryParent(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		root := ca(t, "offline parent", newKey(t), nil, 1)
		sub := ca(t, "subordinate", site.key, &root, 2)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		path, err := s.RegisterPath(uuid.New(), site.c.Site.KeyPlan, pin, [][]byte{sub.cert.Raw}, clock())
		must(t, err)
		sub.path = path
		must(t, s.RecordParent(path, parentCRL(t, root, 1, clock()), clock(), 10))
		g := guardOpen(t, s)
		r, leaf := deliveryFixture(t, g, s, sub)
		// Only the max-age expires. The signed list and original leaf remain
		// valid, and a second issuance is independently refused.
		stale := clock().Add(10 * time.Second)
		s.now = func() time.Time { return stale }
		if ok, err := s.CheckParent(path, stale); ok || err != nil {
			t.Fatal("unexercised parent age", err)
		}
		next, _ := plan(t, sub, 94, "stale")
		id, err := s.Reserve(next)
		must(t, err)
		if _, err = g.Describe(s, id, Revision{Number: 1}, guardBinding(s), guardAuthorization(t, g, s, id)); err != ErrConflict {
			t.Fatal("stale issuance admitted", err)
		}
		out, err := g.Deliver(t.Context(), s, leaf.ID, r.Principal)
		must(t, err)
		if !bytes.Equal(out.Leaf, leaf.Leaf) {
			t.Fatal("original release withheld")
		}
		must(t, s.RecordParent(path, parentCRL(t, root, 2, stale, sub), stale, 10))
		if out, err = g.Deliver(t.Context(), s, leaf.ID, r.Principal); err != ErrConflict || len(out.Leaf) > 0 {
			t.Fatal("revoked parent allowed", err)
		}
		if observeState(t, g, s, leaf.ID, EffectIssued).Delivery != DeliverySuspended {
			t.Fatal("lost parent revocation")
		}
	})
}

func TestGuardDeliveryDiagnostics(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		r, leaf := deliveryFixture(t, g, s, e)
		check := func(id uuid.UUID, principal Digest, want error) {
			t.Helper()
			out, err := g.Deliver(t.Context(), s, id, principal)
			if err != want || len(out.Leaf) > 0 {
				t.Fatalf("expected %v, got %v", want, err)
			}
		}
		check(uuid.Nil, r.Principal, ErrInvalid)
		check(uuid.New(), r.Principal, ErrMissing)
		check(leaf.ID, digest("unrelated principal"), ErrMissing)
		// Corrupt only this disposable store's independent audit marker.
		observed := observeState(t, g, s, leaf.ID, EffectIssued)
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("effect-step", leaf.ID[:], number(observed.Version)), digest("damaged"))
		}))
		check(leaf.ID, digest("unrelated principal"), ErrMissing)
		check(leaf.ID, r.Principal, ErrStore)
		must(t, s.Close())
		check(leaf.ID, r.Principal, ErrClosed)
	})
}
