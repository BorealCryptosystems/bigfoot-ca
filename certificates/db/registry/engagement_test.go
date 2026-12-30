// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

func guardOpen(t *testing.T, stores ...*Store) *Guard {
	t.Helper()
	g, err := NewGuard(stores, 300*time.Second, 16)
	must(t, err)
	return g
}

func guardBinding(stores ...*Store) Binding {
	b := Binding{Class: SoftwareEffect, Provider: digest("local ECDSA instance")}
	for _, s := range stores {
		b.Participants = append(b.Participants, s.config.Site.Domain)
	}
	return b
}

func guardAuthorization(t *testing.T, g *Guard, s *Store, id uuid.UUID) Authorization {
	t.Helper()
	_, v, err := g.lookup(s, id)
	must(t, err)
	alg, err := subjectAlgorithm(v.Request.SPKI)
	must(t, err)
	scope := decision.Scope{
		Protocol:    decision.ACME,
		Generation:  v.Request.Path.Generation,
		Provisioner: "provisioner",
		Population:  "testing",
		Signer:      decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		Subject:     decision.Profile{Algorithm: alg, Usage: x509.KeyUsageDigitalSignature},
	}
	if v.Request.Assignment.Valid() {
		scope.Population = v.Request.Assignment.EffectivePopulation()
	}
	policy := decision.Policy{
		Scope:              scope,
		Global:             decision.Rights{Issue: decision.Allow},
		CertificateSigning: decision.Permitted,
	}
	return Authorization{
		Original: v.Request,
		Initial:  policy,
		Current:  policy,
		Facts: decision.Request{
			Scope:        scope,
			Authorized:   true,
			Account:      "account",
			Proof:        decision.OrderAndCSR,
			Key:          decision.Clear,
			SignerKey:    decision.Clear,
			State:        decision.Active,
			SigningReady: true,
			LeafReady:    true,
		},
	}
}

func describeGuard(t *testing.T, g *Guard, s *Store, id uuid.UUID, b Binding) Footprint {
	t.Helper()
	head, err := s.CurrentRevision()
	must(t, err)
	f, err := g.Describe(s, id, head, b, guardAuthorization(t, g, s, id))
	must(t, err)
	return f
}

func observeState(t *testing.T, g *Guard, s *Store, id uuid.UUID, want EffectState) Observation {
	t.Helper()
	o, err := g.Observe(s, id)
	must(t, err)
	if o.State != want {
		t.Fatalf("expected %s, got %s", want, o.State)
	}
	return o
}

// Close and reopen the real engine at each durable cut. Only the test
// harness can stop execution between private election and dispatch.
func TestEngagementCuts(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, cut := range []string{"before-reservation", "after-reservation", "after-engagement", "after-effect", "after-result"} {
			t.Run(cut, func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				e := guardIssuer(t, s, site)
				g := guardOpen(t, s)
				b := guardBinding(s)
				r, tbs := plan(t, e, 17, cut)
				id := uuid.New()
				var der []byte
				count := 0
				invoke := func() ([]byte, error) {
					count++
					der = sign(t, e, tbs)
					return der, nil
				}
				var err error
				if cut != "before-reservation" {
					id, err = s.Reserve(r)
					must(t, err)
				}
				switch cut {
				case "after-engagement", "after-effect":
					f := describeGuard(t, g, s, id, b)
					ticket, err := g.engage(t.Context(), f)
					must(t, err)
					if cut == "after-effect" {
						must(t, f.dispatch(t.Context()))
						_, err = invoke()
						must(t, err)
					}
					g.release(ticket)
				case "after-result":
					res, err := g.Commit(t.Context(), describeGuard(t, g, s, id, b), invoke)
					must(t, err)
					if len(res.Leaf) > 0 || res.Fingerprint != sha256.Sum256(der) {
						t.Fatal("uncontrolled delivery")
					}
				}
				must(t, s.Close())
				s = site.open(t)
				g = guardOpen(t, s)
				if cut == "before-reservation" {
					if _, err := g.Observe(s, id); err != ErrMissing {
						t.Fatal("invented observation", err)
					}
					if _, err := s.ByIntent(r.Protocol, r.Intent, r.Principal); err != ErrMissing {
						t.Fatal("unexpected intent", err)
					}
					return
				}
				if _, err = s.Reserve(r); err != ErrConflict {
					t.Fatal("replayed reservation", err)
				}
				f := describeGuard(t, g, s, id, b)
				switch cut {
				case "after-reservation":
					observeState(t, g, s, id, EffectReserved)
					must(t, g.Reject(t.Context(), f, digest("cancelled before engagement")))
					observeState(t, g, s, id, EffectRejected)
				case "after-engagement", "after-effect":
					observeState(t, g, s, id, EffectUncertain)
					if _, err := s.Receipt(id); err != ErrMissing {
						t.Fatal("uncertain effect fabricated a receipt", err)
					}
					if cut == "after-effect" && s.Complete(id, der, clock()) != ErrConflict {
						t.Fatal("uncontrolled late completion accepted")
					}
				}
				previous := count
				if _, err = g.Commit(t.Context(), f, invoke); err != ErrConflict || count != previous {
					t.Fatal("second invocation", err, count)
				}
				if cut == "after-result" {
					observeState(t, g, s, id, EffectIssued)
					if _, err := g.Deliver(t.Context(), s, id, digest("foreign")); err != ErrMissing {
						t.Fatal("foreign delivery")
					}
					out, err := g.Deliver(t.Context(), s, id, r.Principal)
					must(t, err)
					if !bytes.Equal(out.Leaf, der) || count != 1 {
						t.Fatal("substitute receipt")
					}
					if observeState(t, g, s, id, EffectIssued).Delivery != DeliveryRecorded {
						t.Fatal("release not journaled")
					}
				} else if cut != "after-effect" && count != 0 {
					t.Fatal("unexpected signature")
				}
			})
		}
	})
}

func TestEngagementParticipants(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		a, b := initFixture(t, engine), initFixture(t, engine)
		s, other := a.open(t), b.open(t)
		e := guardIssuer(t, s, a)
		if _, err := NewGuard([]*Store{s, nil}, time.Second, 2); err == nil {
			t.Fatal("uncontrollable participant")
		}
		if _, err := NewGuard([]*Store{s, s}, time.Second, 2); err == nil {
			t.Fatal("duplicate participant")
		}
		g := guardOpen(t, s, other)
		request, body := plan(t, e, 40, "membership")
		id, err := s.Reserve(request)
		must(t, err)
		if _, err = g.Describe(s, id, Revision{Number: 1}, guardBinding(s), guardAuthorization(t, g, s, id)); err != ErrConflict {
			t.Fatal("missing participant")
		}
		binding := guardBinding(s, other)
		if _, err = g.Describe(s, id, Revision{Number: 2}, binding, guardAuthorization(t, g, s, id)); err != ErrConflict {
			t.Fatal("stale revision")
		}
		f := describeGuard(t, g, s, id, binding)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		calls := 0
		signer := func() ([]byte, error) { calls++; return sign(t, e, body), nil }
		if _, err = g.Commit(ctx, f, signer); !errors.Is(err, context.Canceled) || calls != 0 {
			t.Fatal("effect after cancellation")
		}
		must(t, other.Close())
		if _, err = g.Commit(t.Context(), f, signer); err != ErrClosed || calls != 0 {
			t.Fatal("lost participant ignored")
		}
		must(t, s.Close())
		s = a.open(t)
		if _, err = NewGuard([]*Store{s}, time.Second, 3); err != ErrConflict {
			t.Fatal("forgot mandatory peer on restart", err)
		}
	})
}

func TestProviderFailureNoReplay(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		binding := guardBinding(s)
		binding.Class = ProviderEffect
		request, tbs := plan(t, e, 72, "lost-provider-response")
		id, err := s.Reserve(request)
		must(t, err)
		footprint := describeGuard(t, g, s, id, binding)
		calls := 0
		_, err = g.Commit(t.Context(), footprint, func() ([]byte, error) {
			calls++
			_, err := guardSign(e, tbs)
			if err != nil {
				return nil, err
			}
			return nil, context.DeadlineExceeded
		})
		if err != ErrUncertain || calls != 1 {
			t.Fatal("unknown provider effect misrepresented", err, calls)
		}
		before := observeState(t, g, s, id, EffectUncertain)
		must(t, s.Close())
		s = f.open(t)
		g = guardOpen(t, s)
		if after := observeState(t, g, s, id, EffectUncertain); after != before {
			t.Fatal("restart changed an unknown result")
		}
		if _, err := g.Deliver(t.Context(), s, id, request.Principal); err != ErrConflict {
			t.Fatal("unknown result delivered", err)
		}
		if _, err := s.Receipt(id); err != ErrMissing {
			t.Fatal("receipt invented", err)
		}
		footprint = describeGuard(t, g, s, id, binding)
		_, err = g.Commit(t.Context(), footprint, func() ([]byte, error) {
			calls++
			return guardSign(e, tbs)
		})
		if err != ErrConflict || calls != 1 {
			t.Fatal("provider effect replayed", err, calls)
		}
		next, body := plan(t, e, 73, "independent-after-provider-failure")
		nextID, err := s.Reserve(next)
		must(t, err)
		_, err = g.Commit(t.Context(), describeGuard(t, g, s, nextID, binding), func() ([]byte, error) {
			return guardSign(e, body)
		})
		must(t, err)
		observeState(t, g, s, nextID, EffectIssued)
		observeState(t, g, s, id, EffectUncertain)
	})
}
