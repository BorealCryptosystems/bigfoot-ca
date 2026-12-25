// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestActivationRecertification(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		ctx := t.Context()
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Offline", newKey(t), nil, 1)
		first := ca(t, "Example", f.key, &root, 2)
		next := ca(t, "Example", f.key, &root, 3)
		id := uuid.New()
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		register := func(e issuer) Path {
			path, err := s.RegisterPath(id, f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock())
			must(t, err)
			must(t, s.RecordParent(path, parentCRL(t, root, 1, clock()), clock(), 0))
			return path
		}
		first.path = register(first)
		scope := crlRegister(t, s, first, crlFirstURL)
		g := guardOpen(t, s)
		publishForActivation(t, g, s, first, scope, Digest{})
		q := revisionInput(f, first.path)
		q.Spec.Issuers[0].CRLScope = scope
		a := activationInput(t, s, q, first)
		head, err := g.Activate(ctx, s, a)
		must(t, err)
		original, err := g.DistributionCRL(s, crlFirstURL)
		must(t, err)
		next.path = register(next)
		if err = s.RefreshCRLPath(scope, first.path, next.path); err == nil {
			t.Fatal("unguarded path update")
		}
		q.Expected = head.Number
		q.Previous = head.Candidate
		q.Spec.Issuers[0].Path = next.path
		b := activationInput(t, s, q, next)
		must(t, g.ValidateActivation(ctx, s, b))
		before := crlRead(t, s, scope)
		if before.Policy.Owner != first.path {
			t.Fatal("validation changed CRL owner")
		}
		b.Expected, err = g.Activate(ctx, s, b)
		must(t, err)
		after := crlRead(t, s, scope)
		if after.Policy.Owner != next.path || after.CRLCheckpoint != before.CRLCheckpoint || after.Published.Owner != first.path {
			t.Fatal("publication history changed")
		}
		must(t, g.CheckCurrent(ctx, s, b))
		preserved, err := g.DistributionCRL(s, crlFirstURL)
		must(t, err)
		if !bytes.Equal(preserved, original) {
			t.Fatal("lost current list")
		}
		publishForActivation(t, g, s, next, scope, Digest{})
		if got := crlRead(t, s, scope); got.Published.Owner != next.path || got.Published.Number != "2" {
			t.Fatal("new certificate not used")
		}
		must(t, g.CheckCurrent(ctx, s, b))
	})
}

func TestActivationPublisherRecovery(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		ctx := t.Context()
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		scope := crlRegister(t, s, e, crlFirstURL)
		g := guardOpen(t, s)
		publishForActivation(t, g, s, e, scope, Digest{})
		q := revisionInput(f, e.path)
		q.Spec.Issuers[0].CRLScope = scope
		a := activationInput(t, s, q, e)
		head, err := g.Activate(ctx, s, a)
		must(t, err)
		a.Expected = head
		attempt := uuid.New()
		actor := digest("authorized recovery")
		must(t, g.SuspendPublication(ctx, s, scope, crlRead(t, s, scope).Term, attempt, actor))
		if err = g.CheckPublisher(ctx, s, a); err == nil {
			t.Fatal("uncertain producer reopened")
		}
		h := crlRead(t, s, scope)
		recovery := CRLRecovery{
			Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: head.Number, Term: h.Term, Attempt: attempt,
			Final: h.CRLCheckpoint, Evidence: digest("complete frozen inventory"), Exclusion: digest("previous producer excluded"),
		}
		must(t, g.ReconcilePublication(ctx, s, recovery, actor))
		if err = g.CheckCurrent(ctx, s, a); err == nil {
			t.Fatal("opened before republication")
		}
		must(t, g.CheckPublisher(ctx, s, a))
		publishForActivation(t, g, s, e, scope, Digest{})
		must(t, g.CheckCurrent(ctx, s, a))
	})
}
