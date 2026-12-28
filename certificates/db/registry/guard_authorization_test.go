// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

func TestGuardAuthorization(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		r, tbs := plan(t, e, 50, "original")
		id, err := s.Reserve(r)
		must(t, err)
		rev := Revision{Number: 1}
		binding := guardBinding(s)
		initial := guardAuthorization(t, g, s, id)
		for _, change := range []func(*Authorization){
			func(a *Authorization) { a.Facts.Authorized = false },
			func(a *Authorization) { a.Facts.Key = decision.Blocked },
			func(a *Authorization) { a.Facts.State = decision.Restricted },
			func(a *Authorization) { a.Facts.Proof = decision.SignedRequest },
			func(a *Authorization) { a.Facts.Scope.Generation = uuid.New() },
			func(a *Authorization) { a.Facts.Account = "another" },
			func(a *Authorization) { a.Facts.Scope.Provisioner = "another" },
			func(a *Authorization) { a.Original.Proof = digest("different proof") },
			func(a *Authorization) { a.Original.TBSHash = digest("different tbs") },
			func(a *Authorization) { a.Original.Principal = digest("another") },
			func(a *Authorization) { a.Initial.Global.Issue = decision.Deny },
			func(a *Authorization) { a.Current.Global.Issue = decision.Inherit },
			func(a *Authorization) { a.Current.CertificateSigning = decision.Forbidden },
			func(a *Authorization) { a.Facts.Scope.Subject.Algorithm.Name = "RSA" },
		} {
			a := initial
			change(&a)
			if _, err := g.Describe(s, id, rev, binding, a); err != ErrConflict {
				t.Fatal("invalid authorization", err)
			}
		}
		observeState(t, g, s, id, EffectReserved)
		expires := clock().Add(time.Second)
		auth := initial
		auth.Current.CertificateSigning = decision.ByException
		auth.Current.Exception = &decision.Exception{
			Scope:         auth.Facts.Scope,
			Operation:     decision.Issue,
			Approved:      true,
			Owner:         "test operator",
			Reason:        "profile exception",
			RiskReference: "local decision",
			ReviewAt:      clock(),
			EndsAt:        expires,
		}
		f, err := g.Describe(s, id, rev, binding, auth)
		must(t, err)
		auth.Current.Exception.EndsAt = expires.Add(time.Hour)
		s.now = func() time.Time { return expires }
		calls := 0
		signLeaf := func() ([]byte, error) { calls++; return sign(t, e, tbs), nil }
		if _, err = g.Commit(t.Context(), f, signLeaf); err != ErrConflict || calls != 0 {
			t.Fatal("expired exception committed", err, calls)
		}
		observeState(t, g, s, id, EffectReserved)
		f, err = g.Describe(s, id, rev, binding, initial)
		must(t, err)
		_, err = g.Commit(t.Context(), f, signLeaf)
		must(t, err)
		if calls != 1 {
			t.Fatal("wrong signature count")
		}
	})
}

func TestGuardNativeReplacement(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		r, tbs := plan(t, e, 51, "holder")
		r.Protocol = Native
		r.Account = Digest{}
		r.Order = Digest{}
		old, err := s.Reserve(r)
		must(t, err)
		der := sign(t, e, tbs)
		must(t, s.Complete(old, der, clock()))
		cert, err := x509.ParseCertificate(der)
		must(t, err)
		g := guardOpen(t, s)
		for i, op := range []Operation{Renew, Rekey} {
			spki := r.SPKI
			if op == Rekey {
				spki, err = x509.MarshalPKIXPublicKey(newKey(t).Public())
				must(t, err)
			}
			req, tbs := planWithKey(t, e, uint64(52+i), string(op), spki)
			req.Protocol = Native
			req.Previous = old
			req.Operation = op
			req.Account = Digest{}
			req.Order = Digest{}
			id, err := s.Reserve(req)
			must(t, err)
			auth := guardAuthorization(t, g, s, id)
			scope := auth.Facts.Scope
			scope.Protocol = decision.Native
			auth.Facts.Scope = scope
			auth.Facts.Account = ""
			auth.Facts.Proof = decision.Holder
			auth.Facts.Intent = decision.Operation(op)
			auth.Facts.Previous = &decision.Predecessor{
				Link:        decision.NativeLink,
				Provisioner: scope.Provisioner,
				Generation:  scope.Generation,
				Subject:     scope.Subject,
				Relation:    decision.SameKey,
				Key:         decision.Clear,
				NotBefore:   cert.NotBefore,
				NotAfter:    cert.NotAfter,
				Status:      decision.Current,
			}
			if op == Rekey {
				auth.Facts.Previous.Relation = decision.NewKey
				auth.Facts.Proof = decision.HolderAndNewKey
			}
			auth.Current.Scope = scope
			auth.Current.Global = decision.Rights{Renew: decision.Allow, Rekey: decision.Allow}
			auth.Initial = auth.Current
			f, err := g.Describe(s, id, Revision{Number: 1}, guardBinding(s), auth)
			must(t, err)
			auth.Facts.Previous.Generation = uuid.New()
			if _, err = g.Describe(s, id, Revision{Number: 1}, guardBinding(s), auth); err != ErrConflict {
				t.Fatal("foreign predecessor")
			}
			called := false
			if op == Rekey {
				key := incidentKey(t, r.SPKI)
				must(t, blockTestSubject(s, r.SPKI, incidentDecision(s, key)))
			}
			_, err = g.Commit(t.Context(), f, func() ([]byte, error) { called = true; return sign(t, e, tbs), nil })
			if op == Renew {
				must(t, err)
			} else if err != ErrConflict || called {
				t.Fatal("accepted compromised holder", err)
			}
		}
	})
}

// Force an expired acquisition with an already canceled context. No
// sleeps or assumptions about how fast a database transaction runs.
func TestGuardPriorityAndCancellation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		r, tbs := plan(t, e, 59, "priority")
		id, err := s.Reserve(r)
		must(t, err)
		f := describeGuard(t, g, s, id, guardBinding(s))
		claims := make(resources)
		claims.key(incidentKey(t, r.SPKI), true)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err = g.acquire(ctx, claims.ordered(), true); err != context.Canceled {
			t.Fatal("blocked writer acknowledged", err)
		}
		calls := 0
		if _, err = g.Commit(t.Context(), f, func() ([]byte, error) { calls++; return sign(t, e, tbs), nil }); err != ErrConflict || calls != 0 {
			t.Fatal("reader passed closed admission", err)
		}
		key := incidentKey(t, r.SPKI)
		must(t, blockTestSubject(s, r.SPKI, incidentDecision(s, key)))
		incidentStatus(t, s, key, true)
		observeState(t, g, s, id, EffectReserved)
	})
}
