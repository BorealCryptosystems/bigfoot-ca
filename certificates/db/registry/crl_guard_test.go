// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

func crlRevokeGrant(t *testing.T, s *Store, r RevocationRequest) RevocationAuthorization {
	t.Helper()
	v, err := s.Issuance(r.Issuance)
	must(t, err)
	state, err := s.IssuerState(v.Request.Path.Generation)
	must(t, err)
	subject, err := s.IssuedProfile(v.ID)
	must(t, err)
	scope := decision.Scope{
		Protocol: decision.ACME, Generation: v.Request.Path.Generation, Signer: decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		Subject: subject, Provisioner: "provisioner", Population: "testing",
	}
	if v.Request.Assignment.Valid() {
		scope.Population = v.Request.Assignment.EffectivePopulation()
	}
	return RevocationAuthorization{
		Request: r, Facts: decision.Request{Scope: scope, State: state, Authorized: true, Intent: decision.Revoke, Proof: decision.AuthorizedRevocation, Account: "account"},
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}},
	}
}

func crlPublishGrant(t *testing.T, s *Store, e issuer, ref Digest) (PublicationAuthorization, []byte) {
	t.Helper()
	r, tbs := crlPrepare(t, s, e, ref)
	scope := decision.Scope{
		Protocol: decision.Publisher, Provisioner: "crl", Population: "all",
		Signer: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Generation: r.Owner.Generation,
	}
	facts := decision.Request{
		Scope: scope, Proof: decision.AuthorizedPublication, Intent: decision.PublishCRL, Authorized: true,
		State: decision.Active, SigningReady: true, SignerKey: decision.Clear,
	}
	return PublicationAuthorization{
		Reservation: r, Provider: sha256.Sum256(e.cert.RawSubjectPublicKeyInfo), Facts: facts,
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted},
	}, tbs
}

func crlGuardSign(t *testing.T, g *Guard, s *Store, e issuer, a PublicationAuthorization, tbs []byte) []byte {
	t.Helper()
	var signed []byte
	fp, err := g.SignCRL(t.Context(), s, a, func() ([]byte, error) {
		var err error
		signed, err = guardSign(e, tbs)
		return signed, err
	})
	must(t, err)
	if fp != sha256.Sum256(signed) {
		t.Fatal("wrong result hash")
	}
	return signed
}

func TestCRLGuardLifecycle(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL, crlAlias)
		r, _ := crlIssue(t, s, e, ref, 18)
		g := guardOpen(t, s)
		grant := crlRevokeGrant(t, s, r)
		if err := s.RecordRevocation(r); err != ErrConflict {
			t.Fatal("unguarded revocation", err)
		}
		for _, change := range []func(*RevocationAuthorization){
			func(a *RevocationAuthorization) { a.Policy.Global.Revoke = decision.Deny },
			func(a *RevocationAuthorization) { a.Facts.Authorized = false },
			func(a *RevocationAuthorization) { a.Facts.Proof = decision.Holder },
			func(a *RevocationAuthorization) { a.Facts.State = decision.Retired },
			func(a *RevocationAuthorization) { a.Request.Revision++ },
			func(a *RevocationAuthorization) { a.Request.At = clock().Add(time.Hour) },
			func(a *RevocationAuthorization) {
				a.Facts.Scope.Generation = uuid.New()
				a.Policy.Scope = a.Facts.Scope
			},
			func(a *RevocationAuthorization) { a.Facts.Scope.Subject.Usage = 0; a.Policy.Scope = a.Facts.Scope },
			func(a *RevocationAuthorization) {
				a.Facts.Scope.Provisioner = "foreign"
				a.Policy.Scope = a.Facts.Scope
			},
			func(a *RevocationAuthorization) { a.Facts.Account = "other" },
		} {
			a := grant
			change(&a)
			if _, err := g.Revoke(t.Context(), s, a); err == nil {
				t.Fatal("unauthorized revocation")
			}
		}
		d, err := g.Revoke(t.Context(), s, grant)
		must(t, err)
		if d.Scope != ref || d.Sequence != 1 || d.Request != r {
			t.Fatal("wrong decision")
		}
		if _, err = g.Revoke(t.Context(), s, grant); err != ErrConflict {
			t.Fatal("replayed decision", err)
		}
		a, tbs := crlPublishGrant(t, s, e, ref)
		if err = s.ReserveCRL(a.Reservation); err != ErrConflict {
			t.Fatal("unguarded publication", err)
		}
		for _, change := range []func(*PublicationAuthorization){
			func(b *PublicationAuthorization) { b.Policy.Global.PublishCRL = decision.Deny },
			func(b *PublicationAuthorization) { b.Facts.Authorized = false },
			func(b *PublicationAuthorization) { b.Facts.Proof = decision.Holder },
			func(b *PublicationAuthorization) { b.Facts.State = decision.RevocationOnly },
			func(b *PublicationAuthorization) {
				b.Facts.Scope.Signer.Curve = "P-384"
				b.Policy.Scope = b.Facts.Scope
			},
			func(b *PublicationAuthorization) { b.Reservation.Revision++ },
			func(b *PublicationAuthorization) { b.Reservation.Epoch++ },
			func(b *PublicationAuthorization) { b.Reservation.Term++ },
			func(b *PublicationAuthorization) { b.Reservation.Decisions = digest("other") },
		} {
			b := a
			change(&b)
			if _, err = g.SignCRL(t.Context(), s, b, func() ([]byte, error) { t.Fatal("unauthorized call"); return nil, nil }); err == nil {
				t.Fatal("unauthorized publication")
			}
		}
		der := crlGuardSign(t, g, s, e, a, tbs)
		if err = s.StoreCRL(a.Reservation, der, clock()); err != ErrConflict {
			t.Fatal("unguarded staging", err)
		}
		if _, err = s.StagedCRL(a.Reservation, clock()); err != ErrConflict {
			t.Fatal("unguarded readback", err)
		}
		if _, err = s.PublishedCRL(ref, clock()); err != ErrMissing {
			t.Fatal("attested prematurely", err)
		}
		changed := a
		changed.Provider = digest("other handle")
		if _, err = g.ReadbackCRL(s, changed, crlFirstURL); err == nil {
			t.Fatal("other provider read back")
		}
		if _, err = g.ReadbackCRL(s, a, crlNextURL); err == nil {
			t.Fatal("foreign route")
		}
		seen := map[string][]byte{}
		for _, url := range []string{crlAlias, crlFirstURL} {
			got, err := g.DistributionCRL(s, url)
			must(t, err)
			if !bytes.Equal(got, der) {
				t.Fatal("wrong signed bytes")
			}
			seen[url] = got
			if len(seen) == 1 && g.ConfirmCRL(t.Context(), s, a, seen) != ErrConflict {
				t.Fatal("partial proof accepted")
			}
		}
		seen[crlAlias][0] ^= 1
		if err = g.ConfirmCRL(t.Context(), s, a, seen); err != ErrConflict {
			t.Fatal("substitution", err)
		}
		seen[crlAlias] = der
		if err = s.ConfirmCRL(a.Reservation, seen, clock()); err != ErrConflict {
			t.Fatal("unguarded confirmation", err)
		}
		must(t, g.ConfirmCRL(t.Context(), s, a, seen))
		must(t, s.CheckPublicationEvidence(ref))
		must(t, s.Close())
		s = site.open(t)
		if err = s.RecordRevocation(r); err != ErrConflict {
			t.Fatal("persistent guard bypass", err)
		}
		g = guardOpen(t, s)
		got, err := g.DistributionCRL(s, crlAlias)
		must(t, err)
		if !bytes.Equal(got, der) {
			t.Fatal("readback changed on restart")
		}
		if _, err = g.ReadbackCRL(s, a, crlFirstURL); err == nil {
			t.Fatal("old assignment reopened")
		}
		idx := s.config.index("crl-authorization", ref[:], []byte(a.Reservation.Number))
		h := crlRead(t, s, ref)
		must(t, s.run(true, func(tx transaction) error { return write(tx, idx, digest("foreign grant")) }))
		if _, err = g.DistributionCRL(s, crlAlias); err != ErrStore {
			t.Fatal("corrupt authorization", err)
		}
		if err = s.CheckPublicationEvidence(ref); err != ErrStore {
			t.Fatal("lost proof binding", err)
		}
		must(t, s.run(true, func(tx transaction) error { return write(tx, idx, h.Published.Authorization) }))
		s.now = func() time.Time { return clock().Add(10 * time.Minute) }
		if _, err = g.DistributionCRL(s, crlFirstURL); err == nil {
			t.Fatal("expired list")
		}
		if err = s.CheckPublicationEvidence(ref); err == nil {
			t.Fatal("expired proof")
		}
	})
}
