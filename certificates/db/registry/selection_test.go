// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

type selectionSite struct {
	site   fixture
	s      *Store
	g      *Guard
	e1, e3 issuer
	q      Proposal
	head   Revision
}

func selectionPair(t *testing.T, engine Engine) *selectionSite {
	t.Helper()
	f := initFixture(t, engine)
	s := f.open(t)
	e1, e3 := guardIssuer(t, s, f), crlSecond(t, s)
	first, second := crlRegister(t, s, e1, crlFirstURL), crlRegister(t, s, e3, crlNextURL)
	g := guardOpen(t, s)
	publishForActivation(t, g, s, e1, first, Digest{})
	publishForActivation(t, g, s, e3, second, Digest{})
	q := revisionInput(f, e1.path)
	q.Spec.Issuers[0].CRLScope = first
	q.Spec.Issuers = append(q.Spec.Issuers, IssuerSpec{
		Path: e3.path, KeyRef: digest("second issuer"), Profile: q.Spec.Issuers[0].Profile, State: decision.Active, CRLScope: second,
	})
	q.Spec.Bindings = []IssuerBinding{
		{Protocol: ACME, Provisioner: "provisioner", Fixed: e1.path.Generation},
		{Protocol: Native, Provisioner: "provisioner", Allowed: []uuid.UUID{e1.path.Generation, e3.path.Generation}, Default: e1.path.Generation},
		{Protocol: Native, Provisioner: "fixed", Fixed: e1.path.Generation},
		{Protocol: RA, Provisioner: "provisioner", Fixed: e1.path.Generation},
	}
	d := &selectionSite{site: f, s: s, g: g, e1: e1, e3: e3, q: q}
	d.activate(t)
	return d
}

func (d *selectionSite) activate(t *testing.T) {
	t.Helper()
	input := activationInput(t, d.s, d.q, d.e1, d.e3)
	head, err := d.g.Activate(t.Context(), d.s, input)
	must(t, err)
	d.head = head
	d.q.Expected = head.Number
	d.q.Previous = head.Candidate
}

func (d *selectionSite) order(t *testing.T) Assignment {
	t.Helper()
	var result Assignment
	must(t, d.g.AssignOrder(t.Context(), d.s, d.head, "provisioner", func(a Assignment) error {
		result = a
		return nil
	}))
	if !result.Valid() || result.Revision != d.head {
		t.Fatal("missing order assignment")
	}
	return result
}

func choice(label string) Selection {
	return Selection{
		Protocol: Native, Provisioner: "provisioner", Principal: digest("principal"), Intent: digest("intent" + label),
		RequestHash: digest("request" + label), CSRHash: digest("der" + label), SignedCSRHash: digest("der" + label),
	}
}

func choose(k Selection, id uuid.UUID) Selection {
	k.Selector = []string{id.String()}
	k.SignedSelector = []string{id.String()}
	return k
}

func TestSelectionModes(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		ctx := t.Context()
		k := choice("native")
		selected := choose(k, d.e3.path.Generation)
		for _, bad := range []func(*Selection){
			func(k *Selection) { k.Protocol = ACME },
			func(k *Selection) { k.Protocol = RA },
			func(k *Selection) { k.Protocol = "foreign" },
			func(k *Selection) { k.Provisioner = "fixed" },
			func(k *Selection) { k.Provisioner = "not licensed" },
			func(k *Selection) { k.Principal = Digest{} },
			func(k *Selection) { k.Intent = Digest{} },
			func(k *Selection) { k.RequestHash = Digest{} },
			func(k *Selection) { k.SignedSelector = nil },
			func(k *Selection) { k.Selector = nil },
			func(k *Selection) { k.Selector = []string{} },
			func(k *Selection) { k.SignedSelector = []string{} },
			func(k *Selection) { k.Selector = []string{""} },
			func(k *Selection) { k.Selector = []string{"not an issuer"} },
			func(k *Selection) { k.Selector = append(k.Selector, k.Selector[0]) },
			func(k *Selection) { k.SignedSelector = append(k.SignedSelector, k.SignedSelector[0]) },
			func(k *Selection) { k.SignedSelector = []string{d.e1.path.Generation.String()} },
			func(k *Selection) { *k = choose(*k, uuid.New()) },
			func(k *Selection) { *k = choose(*k, uuid.Nil) },
			func(k *Selection) { k.CSRHash = Digest{} },
			func(k *Selection) { k.SignedCSRHash = Digest{} },
			func(k *Selection) { k.SignedCSRHash = digest("foreign") },
			func(k *Selection) { k.Selector = nil; k.SignedSelector = nil; k.SignedCSRHash = Digest{} },
		} {
			candidate := selected
			bad(&candidate)
			if got, err := d.g.AssignIssuer(ctx, d.s, d.head, candidate); err == nil || got != (Assignment{}) {
				t.Fatal("accepted malformed selection")
			}
		}
		if _, err := d.g.AssignIssuer(ctx, d.s, Revision{}, k); err == nil {
			t.Fatal("wrong revision")
		}
		if _, err := d.g.AssignIssuer(ctx, d.s, d.head, k); err != nil {
			t.Fatal("refusal left an intent", err)
		}
		for _, protocol := range []Protocol{Native, RA} {
			plain := choice(string(protocol) + "-fixed")
			plain.Protocol = protocol
			plain.SignedCSRHash = Digest{}
			if protocol == Native {
				plain.Provisioner = "fixed"
			}
			a, err := d.g.AssignIssuer(ctx, d.s, d.head, plain)
			must(t, err)
			if a.Path != d.e1.path || a.Policy != d.q.Policy {
				t.Fatal("wrong fixed route")
			}
		}
		var calls int
		fail := func(Assignment) error { calls++; return ErrBusy }
		if err := d.g.AssignOrder(ctx, d.s, d.head, "fixed", fail); err == nil || calls != 0 {
			t.Fatal("cross-protocol fallback")
		}
		if err := d.g.AssignOrder(ctx, d.s, d.head, "provisioner", fail); !errors.Is(err, ErrBusy) || calls != 1 {
			t.Fatal("callback replay or missing failure", err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if err := d.g.AssignOrder(canceled, d.s, d.head, "provisioner", fail); !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatal("canceled order creation", err)
		}
	})
}

func TestSelectionReplay(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		ctx := t.Context()
		req := choice("native")
		a, err := d.g.AssignIssuer(ctx, d.s, d.head, req)
		must(t, err)
		if a.Path != d.e1.path {
			t.Fatal("wrong initial default")
		}
		order := d.order(t)
		d.q.Spec.Bindings[0].Fixed = d.e3.path.Generation
		d.q.Spec.Bindings[1].Default = d.e3.path.Generation
		d.q.Policy = digest("updated policy")
		d.activate(t)
		must(t, d.s.Close())
		d.s = d.site.open(t)
		d.g = guardOpen(t, d.s)
		if got, err := d.g.AssignIssuer(ctx, d.s, d.head, req); err != nil || got != a {
			t.Fatal("reassigned after restart", err)
		}
		if next, err := d.g.AssignIssuer(ctx, d.s, d.head, choice("new")); err != nil || next.Path != d.e3.path {
			t.Fatal("new default ignored", err)
		}
		if next := d.order(t); next.Path != d.e3.path || order.Path != d.e1.path || next.Revision.Number != order.Revision.Number+1 {
			t.Fatal("incorrect order revision")
		}
		for _, change := range []func(*Selection){
			func(k *Selection) { k.RequestHash = digest("another") },
			func(k *Selection) { k.Provisioner = "fixed" },
			func(k *Selection) { k.CSRHash = digest("other"); k.SignedCSRHash = k.CSRHash },
			func(k *Selection) { *k = choose(*k, d.e1.path.Generation) },
		} {
			altered := req
			change(&altered)
			if _, err := d.g.AssignIssuer(ctx, d.s, d.head, altered); err != ErrConflict {
				t.Fatal("changed intent", err)
			}
		}
		req.Principal = digest("foreign")
		if _, err := d.g.AssignIssuer(ctx, d.s, d.head, req); err != ErrMissing {
			t.Fatal("foreign visibility", err)
		}
	})
}

func TestSelectionContention(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		var jobs sync.WaitGroup
		type answer struct {
			assignment Assignment
			err        error
		}
		done := make(chan answer, 2)
		start := make(chan struct{})
		req := choice("same operation")
		for _, id := range []uuid.UUID{d.e1.path.Generation, d.e3.path.Generation} {
			jobs.Go(func() {
				<-start
				a, err := d.g.AssignIssuer(t.Context(), d.s, d.head, choose(req, id))
				done <- answer{a, err}
			})
		}
		close(start)
		jobs.Wait()
		one, two := <-done, <-done
		if one.err != nil {
			one, two = two, one
		}
		if one.err != nil || !one.assignment.Valid() || two.err != ErrConflict || two.assignment != (Assignment{}) {
			t.Fatal("non-unique selection", one.err, two.err)
		}
		key := choose(req, one.assignment.Path.Generation)
		must(t, d.s.run(true, func(tx transaction) error {
			return write(tx, d.s.config.index("route-seal", []byte(key.Protocol), key.Intent[:]), sha256.Sum256([]byte("damaged route")))
		}))
		if _, err := d.g.AssignIssuer(t.Context(), d.s, d.head, key); err != ErrStore {
			t.Fatal("lost route changed issuer", err)
		}
		key.Principal = digest("foreign observer")
		if _, err := d.g.AssignIssuer(t.Context(), d.s, d.head, key); err != ErrMissing {
			t.Fatal("foreign proof disclosure", err)
		}
	})
}
