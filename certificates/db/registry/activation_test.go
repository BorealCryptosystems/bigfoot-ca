// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func activationInput(t *testing.T, s *Store, q Proposal, issuers ...issuer) Activation {
	t.Helper()
	ref, err := s.PrepareRevision(q, clock())
	must(t, err)
	return activationFor(t, s, q, ref, issuers...)
}

func activationFor(t *testing.T, s *Store, q Proposal, ref Digest, issuers ...issuer) Activation {
	t.Helper()
	a := Activation{
		Candidate: ref, Expected: Revision{Number: q.Expected, Candidate: q.Previous},
		Epoch: q.Epoch, Authority: q.Authority, Approval: q.Approval, Policy: q.Policy,
		Signers: []SignerBinding{}, OtherRoles: []identity.PublicKey{},
	}
	for _, e := range issuers {
		chain, err := s.LoadPath(e.path)
		must(t, err)
		b := SignerBinding{Path: e.path, KeyRef: chain.KeyRef, Provider: chain.KeyRef}
		b.Prove = func(ctx context.Context, challenge Digest) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			subject, err := ReadinessSubject(challenge)
			if err != nil {
				return nil, err
			}
			return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: subject}, e.key)
		}
		a.Signers = append(a.Signers, b)
	}
	return a
}

func TestActivationCAS(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		a := activationInput(t, s, q, e)
		q.Policy = digest("alternate authorized policy")
		b := activationInput(t, s, q, e)
		ctx := t.Context()
		must(t, g.ValidateActivation(ctx, s, a))
		must(t, g.ValidateActivation(ctx, s, b))
		verifyInitial(t, s)
		type event struct {
			head  Revision
			err   error
			grant Activation
		}
		results := make(chan event, 2)
		var jobs sync.WaitGroup
		start := make(chan struct{})
		for _, grant := range []Activation{a, b} {
			jobs.Go(func() {
				<-start
				head, err := g.Activate(ctx, s, grant)
				results <- event{head, err, grant}
			})
		}
		close(start)
		jobs.Wait()
		win, lose := <-results, <-results
		if win.err != nil {
			win, lose = lose, win
		}
		must(t, win.err)
		if lose.err != ErrConflict || lose.head != (Revision{}) || win.head.Number != 2 || win.head.Candidate != win.grant.Candidate {
			t.Fatal("competing cutover", win.err, lose.err)
		}
		if _, err := g.Activate(ctx, s, win.grant); err != ErrConflict {
			t.Fatal("repeated cutover", err)
		}
		if err := g.CheckCurrent(ctx, s, lose.grant); err == nil {
			t.Fatal("stale startup")
		}
		must(t, s.Close())
		s = f.open(t)
		g = guardOpen(t, s)
		head, err := s.CurrentRevision()
		must(t, err)
		if head != win.head {
			t.Fatal("lost activation")
		}
		win.grant.Expected = head
		must(t, g.CheckCurrent(ctx, s, win.grant))
		win.grant.Signers[0].Provider = digest("foreign")
		if err := g.CheckCurrent(ctx, s, win.grant); err == nil {
			t.Fatal("different provider reopened")
		}
	})
}

func TestActivationProof(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		a := activationInput(t, s, q, e)
		ctx := t.Context()
		for _, change := range []func(*Activation){
			func(a *Activation) { a.Expected.Number++ },
			func(a *Activation) { a.Authority = uuid.New() },
			func(a *Activation) { a.Epoch++ },
			func(a *Activation) { a.Policy = digest("another") },
			func(a *Activation) { a.Approval = Digest{} },
			func(a *Activation) { a.OtherRoles = nil },
			func(a *Activation) { a.Signers = nil },
			func(a *Activation) { a.Signers[0].KeyRef = digest("wrong reference") },
			func(a *Activation) { a.Signers[0].Path.Version = digest("wrong version") },
			func(a *Activation) { a.Signers[0].Path.Chain = digest("wrong path") },
			func(a *Activation) { a.Signers = append(a.Signers, a.Signers[0]) },
			func(a *Activation) { a.Signers[0].Provider = Digest{} },
			func(a *Activation) {
				a.OtherRoles = []identity.PublicKey{incidentKey(t, e.cert.RawSubjectPublicKeyInfo)}
			},
		} {
			b := a
			b.Signers = []SignerBinding{a.Signers[0]}
			b.Signers[0].Prove = func(context.Context, Digest) ([]byte, error) { t.Fatal("unauthorized probe"); return nil, ErrInvalid }
			change(&b)
			if _, err := g.Activate(ctx, s, b); err == nil {
				t.Fatal("missing control")
			}
			verifyInitial(t, s)
		}
		prove := a.Signers[0].Prove
		sample, err := prove(ctx, digest("replayed challenge"))
		must(t, err)
		a.Signers[0].Prove = func(context.Context, Digest) ([]byte, error) { return sample, nil }
		if _, err = g.Activate(ctx, s, a); err != ErrConflict {
			t.Fatal("replayed readiness", err)
		}
		verifyInitial(t, s)
		child, stop := context.WithCancel(ctx)
		defer stop()
		a.Signers[0].Prove = func(ctx context.Context, challenge Digest) ([]byte, error) {
			der, err := prove(ctx, challenge)
			stop()
			return der, err
		}
		if _, err = g.Activate(child, s, a); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled activation", err)
		}
		verifyInitial(t, s)
		var calls atomic.Int32
		key := incidentKey(t, e.cert.RawSubjectPublicKeyInfo)
		a.Signers[0].Prove = func(ctx context.Context, challenge Digest) ([]byte, error) {
			calls.Add(1)
			der, err := prove(ctx, challenge)
			must(t, recordTestCARevocation(s, key.RawDER(), incidentDecision(s, key)))
			return der, err
		}
		if _, err = g.Activate(ctx, s, a); err != ErrConflict {
			t.Fatal("compromise during proof", err)
		}
		if _, err = g.Activate(ctx, s, a); err == nil || calls.Load() != 1 {
			t.Fatal("blocked key reached signer", err)
		}
		verifyInitial(t, s)
	})
}

func TestActivationPeerRoles(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		f2 := initFixture(t, engine)
		peer := f2.open(t)
		other := guardIssuer(t, peer, f2)
		g := guardOpen(t, s, peer)
		ctx := t.Context()
		q := revisionInput(f, e.path)
		short := activationInput(t, s, q, e)
		if _, err := g.Activate(ctx, s, short); err != ErrConflict {
			t.Fatal("missing domain", err)
		}
		q.Participants = append(q.Participants, f2.c.Site.Domain)
		a := activationInput(t, s, q, e)
		a.OtherRoles = []identity.PublicKey{incidentKey(t, other.cert.RawSubjectPublicKeyInfo)}
		if _, err := g.Activate(ctx, s, a); err != ErrConflict {
			t.Fatal("CA reused for another role", err)
		}
		service, err := x509.MarshalPKIXPublicKey(&newKey(t).PublicKey)
		must(t, err)
		a.OtherRoles = []identity.PublicKey{incidentKey(t, service)}
		head, err := g.Activate(ctx, s, a)
		must(t, err)
		otherQ := revisionInput(f2, other.path)
		otherQ.Participants = append(otherQ.Participants, f.c.Site.Domain)
		b := activationInput(t, peer, otherQ, other)
		b.OtherRoles = a.OtherRoles
		if _, err = g.Activate(ctx, peer, b); err != ErrConflict {
			t.Fatal("service role collision", err)
		}
		b.OtherRoles = []identity.PublicKey{}
		_, err = g.Activate(ctx, peer, b)
		must(t, err)
		a.Expected = head
		must(t, g.CheckCurrent(ctx, s, a))
		a.OtherRoles = []identity.PublicKey{}
		if err = g.CheckCurrent(ctx, s, a); err != ErrConflict {
			t.Fatal("removed role undetected", err)
		}
	})
}

func TestActivationPending(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		a := activationInput(t, s, revisionInput(f, e.path), e)
		r, tbs := plan(t, e, 38, "pending")
		id, err := s.Reserve(r)
		must(t, err)
		flight := describeGuard(t, g, s, id, guardBinding(s))
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		_, err = g.Commit(ctx, flight, func() ([]byte, error) {
			if _, err := g.Activate(ctx, s, a); err != ErrBusy {
				t.Fatal("cutover during incompatible signature", err)
			}
			verifyInitial(t, s)
			return guardSign(e, tbs)
		})
		must(t, err)
		_, err = g.Activate(ctx, s, a)
		must(t, err)
	})
}
