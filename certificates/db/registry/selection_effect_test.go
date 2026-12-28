// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

func TestSelectionIssueNative(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		g, s, ctx := d.g, d.s, t.Context()
		r, body := continuityLeafPlan(t, d.e3, 42, crlNextURL)
		r.Protocol = Native
		r.Account = Digest{}
		r.Order = Digest{}
		r.Revision = d.head.Number
		r.Publication = d.q.Spec.Issuers[1].CRLScope
		k := choose(choice("continuity42"), d.e3.path.Generation)
		a, err := g.AssignIssuer(ctx, s, d.head, k)
		must(t, err)
		r.Assignment = a
		r.CSRHash = k.CSRHash
		for _, alter := range []func(*Request){
			func(v *Request) { v.Assignment = Assignment{} },
			func(v *Request) { v.Assignment.Epoch++ },
			func(v *Request) { v.Assignment.Authority = uuid.New() },
			func(v *Request) { v.Assignment.Policy = digest("wrong policy") },
			func(v *Request) { v.Assignment.Revision.Number-- },
			func(v *Request) { v.Assignment.Revision.Candidate = digest("wrong candidate") },
			func(v *Request) {
				v.Path = d.e1.path
				v.Assignment.Path = v.Path
				v.Publication = d.q.Spec.Issuers[0].CRLScope
			},
			func(v *Request) { v.CSRHash = digest("another request") },
			func(v *Request) { v.Intent = digest("unassigned intent") },
			func(v *Request) { v.RequestHash = digest("changed input") },
			func(v *Request) { v.Principal = digest("other principal") },
			func(v *Request) { v.Provisioner = digest("foreign provisioner") },
			func(v *Request) { v.Protocol = RA },
		} {
			bad := r
			alter(&bad)
			if _, err := s.Reserve(bad); err == nil {
				t.Fatal("rebound reservation")
			}
		}
		id, err := s.Reserve(r)
		must(t, err)
		auth := guardAuthorization(t, g, s, id)
		auth.Facts.Scope.Protocol = decision.Native
		auth.Facts.Intent = decision.Issue
		auth.Facts.Proof = decision.SignedRequest
		auth.Facts.Account = ""
		auth.Initial.Scope = auth.Facts.Scope
		auth.Current = auth.Initial
		binding := guardBinding(s)
		f, err := g.Describe(s, id, d.head, binding, auth)
		must(t, err)
		result, err := g.Commit(ctx, f, func() ([]byte, error) { return guardSign(d.e3, body) })
		must(t, err)
		if result.ID != id || !present(result.Fingerprint) {
			t.Fatal("missing result")
		}
		stored, err := s.ByIntent(Native, r.Intent, r.Principal)
		must(t, err)
		if stored.Request.Assignment != a || stored.Request.Path != d.e3.path {
			t.Fatal("wrong issuance owner")
		}
		if _, err = g.Commit(ctx, f, func() ([]byte, error) { t.Fatal("duplicate signing effect"); return nil, ErrConflict }); err == nil {
			t.Fatal("replayed signing")
		}
	})
}

func TestSelectionOrderRights(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		g, s, ctx := d.g, d.s, t.Context()
		origin := d.order(t)
		d.q.Policy = digest("new rights")
		d.q.Spec.Bindings[0].Fixed = d.e3.path.Generation
		d.q.Spec.Issuers[0].State = decision.Restricted
		d.activate(t)
		r, body := continuityLeafPlan(t, d.e1, 51, crlFirstURL)
		r.Assignment = origin
		r.Revision = d.head.Number
		r.Publication = d.q.Spec.Issuers[0].CRLScope
		for _, alter := range []func(*Request){
			func(v *Request) { v.Assignment = Assignment{} },
			func(v *Request) {
				v.Assignment.Path = d.e3.path
				v.Path = d.e3.path
				v.Publication = d.q.Spec.Issuers[1].CRLScope
			},
			func(v *Request) { v.Assignment.Revision = d.head; v.Assignment.Policy = d.q.Policy },
			func(v *Request) { v.Assignment.Revision.Candidate = d.head.Candidate },
			func(v *Request) { v.Provisioner = digest("fixed") },
		} {
			bad := r
			alter(&bad)
			if _, err := s.Reserve(bad); err == nil {
				t.Fatal("reassigned old order")
			}
		}
		id, err := s.Reserve(r)
		must(t, err)
		auth := guardAuthorization(t, g, s, id)
		auth.Facts.State = decision.Restricted
		binding := guardBinding(s)
		if _, err = g.Describe(s, id, d.head, binding, auth); err == nil {
			t.Fatal("missing restricted permission")
		}
		auth.Current.Issuer.Issue = decision.Allow
		if _, err = g.Describe(s, id, d.head, binding, auth); err == nil {
			t.Fatal("initial grant ignored")
		}
		auth.Initial.Issuer.Issue = decision.Allow
		f, err := g.Describe(s, id, d.head, binding, auth)
		must(t, err)
		_, err = g.Commit(ctx, f, func() ([]byte, error) { return guardSign(d.e1, body) })
		must(t, err)
		pending, _ := continuityLeafPlan(t, d.e1, 52, crlFirstURL)
		pending.Assignment = origin
		pending.Revision = d.head.Number
		pending.Publication = r.Publication
		candidate, err := s.Reserve(pending)
		must(t, err)
		auth = guardAuthorization(t, g, s, candidate)
		auth.Facts.State = decision.Restricted
		auth.Initial.Issuer.Issue = decision.Allow
		auth.Current = auth.Initial
		f, err = g.Describe(s, candidate, d.head, binding, auth)
		must(t, err)
		d.q.Spec.Issuers[0].State = decision.RevocationOnly
		d.q.Spec.Bindings = d.q.Spec.Bindings[:2]
		d.q.Spec.Bindings[1].Allowed = []uuid.UUID{d.e3.path.Generation}
		d.q.Spec.Bindings[1].Default = d.e3.path.Generation
		d.activate(t)
		if _, err = g.Commit(ctx, f, func() ([]byte, error) { t.Fatal("late signature"); return nil, ErrInvalid }); err == nil {
			t.Fatal("withdrawn authorization")
		}
		next, _ := continuityLeafPlan(t, d.e1, 53, crlFirstURL)
		next.Assignment = origin
		next.Revision = d.head.Number
		next.Publication = r.Publication
		if _, err = s.Reserve(next); err == nil {
			t.Fatal("revocation-only issuer")
		}
		if next := d.order(t); next.Path != d.e3.path {
			t.Fatal("new order did not follow current route")
		}
	})
}

func TestSelectionOrderFence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		ctx := t.Context()
		done := make(chan error, 1)
		ready := make(chan Assignment, 1)
		release := make(chan struct{})
		child, cancel := context.WithCancel(ctx)
		finished := make(chan struct{})
		defer func() {
			cancel()
			<-finished
		}()
		go func() {
			defer close(finished)
			done <- d.g.AssignOrder(child, d.s, d.head, "provisioner", func(a Assignment) error {
				ready <- a
				select {
				case <-child.Done():
					return child.Err()
				case <-release:
					return nil
				}
			})
		}()
		select {
		case a := <-ready:
			if a.Path != d.e1.path {
				t.Fatal("unexpected order")
			}
		case err := <-done:
			t.Fatal("order never admitted", err)
		}
		d.g.mu.Lock()
		valid := len(d.g.running) == 1
		for holder := range d.g.running {
			valid = valid && len(holder.claims) == 1 && holder.claims[0].Resource.Rank == 1 && !holder.claims[0].Exclusive
		}
		d.g.mu.Unlock()
		if !valid {
			t.Fatal("order writer retained non-policy resources")
		}
		// A real compromise must be able to take priority while the separate
		// order store is busy. The pending order never grants a right to sign.
		key := incidentKey(t, d.e1.cert.RawSubjectPublicKeyInfo)
		declaration := incidentDecision(d.s, key)
		declaration.Revision = d.head.Number
		must(t, recordTestCARevocation(d.s, key.RawDER(), declaration))
		close(release)
		must(t, <-done)
		if _, err := d.g.AssignIssuer(ctx, d.s, d.head, choice("blocked")); err == nil {
			t.Fatal("blocked default silently reassigned")
		}
		if err := d.g.AssignOrder(ctx, d.s, d.head, "provisioner", func(Assignment) error { t.Fatal("blocked issuer"); return nil }); err == nil {
			t.Fatal("ACME did not fail closed")
		}
	})
}
