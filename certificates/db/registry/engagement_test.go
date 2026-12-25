// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func recovery(t *testing.T, g *Guard, s *Store, id uuid.UUID) RecoveryProof {
	t.Helper()
	head, err := s.CurrentRevision()
	must(t, err)
	o, err := g.Observe(s, id)
	must(t, err)
	return RecoveryProof{
		Authority:  s.config.Site.Authority,
		Epoch:      s.config.Epoch,
		Expected:   head,
		ID:         id,
		Version:    o.Version,
		Commitment: o.Commitment,
		Actor:      digest("authorized recovery operator"),
		Proof:      digest("authenticated recovery manifest"),
		Exclusion:  digest("exclusive local producer closure"),
	}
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
					p := recovery(t, g, s, id)
					if cut == "after-effect" {
						if _, err = g.Reconcile(s, p); err != ErrUncertain {
							t.Fatal("absence treated as non-issuance", err)
						}
						if err = s.Complete(id, der, clock()); err != ErrConflict {
							t.Fatal("uncontrolled completion", err)
						}
						p.Leaf = bytes.Clone(der)
						p.Leaf[len(p.Leaf)-1] ^= 1
						if _, err = g.Reconcile(s, p); err == nil {
							t.Fatal("accepted damaged evidence")
						}
						p.Leaf = der
					}
					first, err := g.Reconcile(s, p)
					must(t, err)
					again, err := g.Reconcile(s, p)
					must(t, err)
					if first != again {
						t.Fatal("recovery not idempotent")
					}
					if cut == "after-engagement" {
						observeState(t, g, s, id, EffectRejected)
					}
				}
				previous := count
				if _, err = g.Commit(t.Context(), f, invoke); err != ErrConflict || count != previous {
					t.Fatal("second invocation", err, count)
				}
				if cut == "after-result" || cut == "after-effect" {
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
				} else if count != 0 {
					t.Fatal("unexpected signature")
				}
			})
		}
	})
}

func TestEngagementIsolation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, "https://example.test/registry.crl")
		r, tbs := plan(t, e, 18, "isolation")
		r.Publication = ref
		id, err := s.Reserve(r)
		must(t, err)
		g := guardOpen(t, s)
		f := describeGuard(t, g, s, id, guardBinding(s))
		var actual []byte
		_, err = g.Commit(t.Context(), f, func() ([]byte, error) {
			actual = sign(t, e, tbs)
			return nil, context.DeadlineExceeded
		})
		if err != ErrUncertain {
			t.Fatal("signature outcome guessed", err)
		}
		p := recovery(t, g, s, id)
		for _, change := range []func(*RecoveryProof){
			func(p *RecoveryProof) { p.Authority = uuid.New() },
			func(p *RecoveryProof) { p.Exclusion = Digest{} },
			func(p *RecoveryProof) { p.Epoch++ },
			func(p *RecoveryProof) { p.Expected.Number++ },
			func(p *RecoveryProof) { p.Version++ },
			func(p *RecoveryProof) { p.Commitment = digest("wrong evidence") },
			func(p *RecoveryProof) { p.Isolation = &RevocationRequest{} },
		} {
			wrong := p
			change(&wrong)
			if _, err = g.Reconcile(s, wrong); err == nil {
				t.Fatal("accepted foreign closure")
			}
		}
		p.Isolation = &RevocationRequest{
			Authority: p.Authority,
			Epoch:     p.Epoch,
			Revision:  p.Expected.Number,
			Issuance:  id,
			At:        clock(),
			Actor:     digest("revocation officer"),
			Proof:     digest("authorization of serial prohibition"),
			Reason:    6,
		}
		observed, err := g.Reconcile(s, p)
		must(t, err)
		if observed.State != EffectIsolated {
			t.Fatal("potential effect falsely closed")
		}
		d, err := s.Revocation(id)
		must(t, err)
		if !d.Conservatory || d.Serial != r.Serial || d.Scope != ref || d.Sequence != 1 || present(d.Fingerprint) {
			t.Fatal("wrong conservative serial decision")
		}
		decisions, err := s.CRLDecisions(ref, 1, 0, 1)
		must(t, err)
		if len(decisions) != 1 || decisions[0] != d {
			t.Fatal("missing publication work")
		}
		if _, err = s.Reserve(r); err != ErrConflict {
			t.Fatal("serial recycled")
		}
		next, body := plan(t, e, 19, "unrelated")
		next.Publication = ref
		nextID, err := s.Reserve(next)
		must(t, err)
		_, err = g.Commit(t.Context(), describeGuard(t, g, s, nextID, guardBinding(s)), func() ([]byte, error) { return sign(t, e, body), nil })
		must(t, err)
		proof := recovery(t, g, s, id)
		proof.Leaf = actual
		_, err = g.Reconcile(s, proof)
		must(t, err)
		observeState(t, g, s, id, EffectIssued)
		if out, err := g.Deliver(t.Context(), s, id, r.Principal); err != ErrConflict || len(out.Leaf) != 0 {
			t.Fatal("isolated serial released")
		}
		again, err := g.Reconcile(s, p)
		must(t, err)
		if observed != again {
			t.Fatal("changed prior recovery fact")
		}
	})
}

func TestEngagementProviderEvidence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		b := guardBinding(s)
		b.Class = ProviderEffect
		b.Provider = sha256.Sum256(pub)
		for i, caseName := range []string{"result", "final-refusal"} {
			t.Run(caseName, func(t *testing.T) {
				r, tbs := plan(t, e, uint64(20+i), caseName)
				id, err := s.Reserve(r)
				must(t, err)
				f := describeGuard(t, g, s, id, b)
				ticket, err := g.engage(t.Context(), f)
				must(t, err)
				must(t, f.dispatch(t.Context()))
				var der []byte
				var fingerprint Digest
				if caseName == "result" {
					der = sign(t, e, tbs)
					fingerprint = sha256.Sum256(der)
				}
				g.release(ticket)
				proof := recovery(t, g, s, id)
				proof.Leaf = der
				proof.ProviderKey = pub
				proof.Attestation = ed25519.Sign(priv, ProviderStatement(digest("foreign operation"), fingerprint))
				if _, err = g.Reconcile(s, proof); err != ErrConflict {
					t.Fatal("foreign provider attestation", err)
				}
				proof.Attestation = ed25519.Sign(priv, ProviderStatement(proof.Commitment, fingerprint))
				observed, err := g.Reconcile(s, proof)
				must(t, err)
				if caseName == "result" && observed.State != EffectIssued || caseName == "final-refusal" && observed.State != EffectRejected {
					t.Fatal("wrong conclusion")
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
