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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func publishForActivation(t *testing.T, g *Guard, s *Store, e issuer, scope Digest, candidate Digest) PublicationAuthorization {
	t.Helper()
	a, body := crlPublishGrant(t, s, e, scope)
	head, err := s.CurrentRevision()
	must(t, err)
	a.Reservation.Revision = head.Number
	a.Candidate = candidate
	a.Policy.Issuer.PublishCRL = decision.Allow
	der := crlGuardSign(t, g, s, e, a, body)
	read := make(map[string][]byte)
	for _, raw := range crlRead(t, s, scope).Policy.urls() {
		data, err := g.ReadbackCRL(s, a, raw)
		must(t, err)
		if !bytes.Equal(data, der) {
			t.Fatal("different preview bytes")
		}
		read[raw] = data
	}
	must(t, g.ConfirmCRL(t.Context(), s, a, read))
	return a
}

func TestActivationPublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		ctx := t.Context()
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		first := crlRegister(t, s, e, crlFirstURL)
		revoke, _ := crlIssue(t, s, e, first, 110)
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		q.Spec.Issuers[0].CRLScope = first
		bootstrap := activationInput(t, s, q, e)
		if _, err := g.Activate(ctx, s, bootstrap); err == nil {
			t.Fatal("unproved publication accepted")
		}
		verifyInitial(t, s)
		publishForActivation(t, g, s, e, first, Digest{})
		head, err := g.Activate(ctx, s, bootstrap)
		must(t, err)
		unchanged := func() {
			t.Helper()
			if actual, err := s.CurrentRevision(); err != nil || actual != head {
				t.Fatal("partial cutover", err)
			}
		}
		next := crlSecond(t, s)
		second := crlRegister(t, s, next, crlNextURL)
		q.Expected = head.Number
		q.Previous = head.Candidate
		q.Spec.Issuers = append(q.Spec.Issuers, IssuerSpec{
			Path: next.path, Profile: q.Spec.Issuers[0].Profile, State: decision.Active,
			KeyRef: digest("second issuer"), CRLScope: second,
		})
		q.Spec.Bindings = append(q.Spec.Bindings, IssuerBinding{Protocol: Native, Provisioner: "other", Fixed: next.path.Generation})
		input := activationInput(t, s, q, e, next)
		if _, err := g.Activate(ctx, s, input); err == nil {
			t.Fatal("missing second list accepted")
		}
		unchanged()
		a, _ := crlPublishGrant(t, s, next, second)
		a.Reservation.Revision = head.Number
		for _, mutate := range []func(*PublicationAuthorization){
			func(p *PublicationAuthorization) { p.Candidate = input.Candidate },
			func(p *PublicationAuthorization) { p.Policy.Issuer.PublishCRL = decision.Allow },
			func(p *PublicationAuthorization) {
				p.Candidate = bootstrap.Candidate
				p.Policy.Issuer.PublishCRL = decision.Allow
			},
			func(p *PublicationAuthorization) {
				p.Candidate = input.Candidate
				p.Policy.Issuer.PublishCRL = decision.Allow
				p.Facts.State = decision.RevocationOnly
			},
		} {
			bad := a
			mutate(&bad)
			if _, err := g.SignCRL(ctx, s, bad, func() ([]byte, error) { t.Fatal("unauthorized preview reached signer"); return nil, ErrInvalid }); err == nil {
				t.Fatal("invalid preview")
			}
		}
		publishForActivation(t, g, s, next, second, input.Candidate)
		if _, err := g.DistributionCRL(s, crlNextURL); err == nil {
			t.Fatal("route leaked before activation")
		}
		must(t, g.ValidateActivation(ctx, s, input))
		unchanged()
		revoke.Revision = head.Number
		_, err = g.Revoke(ctx, s, crlRevokeGrant(t, s, revoke))
		must(t, err)
		bootstrap.Expected = head
		if err = g.CheckCurrent(ctx, s, bootstrap); err == nil {
			t.Fatal("cold start with debt")
		}
		must(t, g.CheckPublisher(ctx, s, bootstrap))
		badPublisher := bootstrap
		badPublisher.Policy = digest("foreign publisher")
		if err = g.CheckPublisher(ctx, s, badPublisher); err == nil {
			t.Fatal("wrong policy opened publisher")
		}
		if _, err = g.Activate(ctx, s, input); err == nil {
			t.Fatal("debt between validation and activation")
		}
		unchanged()
		publishForActivation(t, g, s, e, first, Digest{})
		must(t, g.CheckCurrent(ctx, s, bootstrap))
		must(t, g.ValidateActivation(ctx, s, input))
		// A simultaneous publication changes the snapshot during the
		// challenge. Even fresh evidence cannot substitute for the pinned list.
		original := input.Signers[0].Prove
		input.Signers[0].Prove = func(ctx context.Context, challenge Digest) ([]byte, error) {
			der, err := original(ctx, challenge)
			publishForActivation(t, g, s, next, second, input.Candidate)
			return der, err
		}
		if _, err = g.Activate(ctx, s, input); err == nil {
			t.Fatal("changed proof not detected")
		}
		unchanged()
		input.Signers[0].Prove = original
		installed, err := g.Activate(ctx, s, input)
		must(t, err)
		if installed.Number != head.Number+1 || installed.Candidate != input.Candidate {
			t.Fatal("unexpected revision")
		}
		der, err := g.DistributionCRL(s, crlNextURL)
		must(t, err)
		if sha256.Sum256(der) != crlRead(t, s, second).Published.Fingerprint {
			t.Fatal("wrong generation published")
		}
		input.Expected = installed
		must(t, g.CheckCurrent(ctx, s, input))
		s.now = func() time.Time { return clock().Add(10 * time.Minute) }
		if err = g.CheckCurrent(ctx, s, input); err == nil {
			t.Fatal("expired proof reopened")
		}
		must(t, g.CheckPublisher(ctx, s, input))
	})
}

func TestActivationAlias(t *testing.T) {
	shared, left, right := incidentPairs(t)
	engines(t, func(t *testing.T, engine Engine) {
		f1, f2 := initFixture(t, engine), initFixture(t, engine)
		s1, s2 := f1.open(t), f2.open(t)
		e1, e2 := guardIssuer(t, s1, f1), guardIssuer(t, s2, f2)
		g := guardOpen(t, s1, s2)
		q1, q2 := revisionInput(f1, e1.path), revisionInput(f2, e2.path)
		q1.Participants = append(q1.Participants, f2.c.Site.Domain)
		q2.Participants = append(q2.Participants, f1.c.Site.Domain)
		a1, a2 := activationInput(t, s1, q1, e1), activationInput(t, s2, q2, e2)
		a1.OtherRoles = []identity.PublicKey{left}
		head, err := g.Activate(t.Context(), s1, a1)
		must(t, err)
		for _, role := range []identity.PublicKey{left, shared, right} {
			a2.OtherRoles = []identity.PublicKey{role}
			if _, err = g.Activate(t.Context(), s2, a2); !errors.Is(err, ErrConflict) {
				t.Fatal("cross-domain material reuse", err)
			}
			verifyInitial(t, s2)
		}
		a1.Expected = head
		must(t, g.CheckCurrent(t.Context(), s1, a1))
	})
}

func TestActivationExpiry(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		issuer := ca(t, "offline parent", newKey(t), nil, 1)
		e := ca(t, "intermediate", f.key, &issuer, 2)
		pin := sha256.Sum256(issuer.cert.Raw)
		must(t, s.PinAnchor(issuer.cert.Raw, pin, clock()))
		var err error
		e.path, err = s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock())
		must(t, err)
		must(t, s.RecordParent(e.path, parentCRL(t, issuer, 1, clock()), clock(), 5))
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		q.Spec.Issuers[0].MaxAgeSeconds = 5
		a := activationInput(t, s, q, e)
		original := a.Signers[0].Prove
		a.Signers[0].Prove = func(ctx context.Context, challenge Digest) ([]byte, error) {
			der, err := original(ctx, challenge)
			s.now = func() time.Time { return clock().Add(5 * time.Second) }
			return der, err
		}
		if _, err = g.Activate(t.Context(), s, a); err == nil {
			t.Fatal("stale parent after proof")
		}
		verifyInitial(t, s)
		a.Signers[0].Prove = original
		at := s.now()
		must(t, s.RecordParent(e.path, parentCRL(t, issuer, 2, at), at, 5))
		_, err = g.Activate(t.Context(), s, a)
		must(t, err)
	})
}
