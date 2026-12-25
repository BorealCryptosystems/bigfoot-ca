// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func acmeLeafPlan(t *testing.T, e issuer, n uint64, url string, spki []byte) (Request, []byte) {
	t.Helper()
	r, body := continuityLeafPlan(t, e, n, url)
	if spki == nil {
		return r, body
	}
	r.SPKI = spki
	alg, err := asn1.Marshal(algorithm())
	must(t, err)
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "probe.example"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		AuthorityKeyId:        e.cert.SubjectKeyId,
		NotBefore:             clock().Add(-time.Minute),
		NotAfter:              clock().Add(30 * time.Minute),
		CRLDistributionPoints: []string{url},
	}
	body, err = composite.MarshalUnsignedX509Template(template, e.cert.RawSubject, spki, alg, n, derLimits())
	must(t, err)
	r.TBSHash = sha256.Sum256(body)
	return r, body
}

func TestSelectionACMEGeneration(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, mode := range []string{"same", "new", "revoked", "rsa"} {
			t.Run(mode, func(t *testing.T) { testACMESelection(t, engine, mode) })
		}
	})
}

func testACMESelection(t *testing.T, engine Engine, mode string) {
	d := selectionPair(t, engine)
	g, s := d.g, d.s
	var key []byte
	if mode == "rsa" {
		subject, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		key, err = x509.MarshalPKIXPublicKey(&subject.PublicKey)
		must(t, err)
	}
	r, body := acmeLeafPlan(t, d.e1, 61, crlFirstURL, key)
	r.Assignment = d.order(t)
	r.Revision = d.head.Number
	r.Publication = d.q.Spec.Issuers[0].CRLScope
	id, err := s.Reserve(r)
	must(t, err)
	grant := guardAuthorization(t, g, s, id)
	f, err := g.Describe(s, id, d.head, guardBinding(s), grant)
	must(t, err)
	_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return guardSign(d.e1, body) })
	must(t, err)
	res, err := s.Receipt(id)
	must(t, err)
	if mode == "rsa" {
		grant.Initial.Global = decision.Rights{Renew: decision.Allow}
		grant.Current.Global = grant.Initial.Global
		next, b := acmeLeafPlan(t, d.e1, 62, crlFirstURL, key)
		next.Operation = ""
		next.Assignment = d.order(t)
		next.Publication = r.Publication
		next.Revision = d.head.Number
		grant.Original = next
		if _, err = s.ClassifyACME(grant, nil, 0, clock()); err == nil {
			t.Fatal("renewal permission implied issue")
		}
		altered := grant
		subject, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		altered.Original.SPKI, err = x509.MarshalPKIXPublicKey(&subject.PublicKey)
		must(t, err)
		if _, err = s.ClassifyACME(altered, res.Leaf, decision.Exact, clock()); err == nil {
			t.Fatal("renewal permission implied rekey")
		}
		altered = grant
		altered.Facts.Scope.Subject.Usage |= x509.KeyUsageKeyEncipherment
		altered.Initial.Scope = altered.Facts.Scope
		altered.Current.Scope = altered.Facts.Scope
		if _, err = s.ClassifyACME(altered, res.Leaf, decision.Exact, clock()); err == nil {
			t.Fatal("renewal permission implied profile change")
		}
		renewal, err := s.ClassifyACME(grant, res.Leaf, decision.Exact, clock())
		must(t, err)
		if renewal.Original.Operation != Renew {
			t.Fatal("RSA not renewable")
		}
		nextID, err := s.Reserve(renewal.Original)
		must(t, err)
		f, err = g.Describe(s, nextID, d.head, guardBinding(s), renewal)
		must(t, err)
		_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return guardSign(d.e1, b) })
		must(t, err)
		return
	}
	if mode == "same" {
		key = r.SPKI
	}
	d.q.Spec.Bindings[0].Fixed = d.e3.path.Generation
	d.q.Policy = digest("new target")
	d.activate(t)
	next, body := acmeLeafPlan(t, d.e3, 62, crlNextURL, key)
	next.Operation = ""
	next.Assignment = d.order(t)
	next.Publication = d.q.Spec.Issuers[1].CRLScope
	next.Revision = d.head.Number
	grant.Original = next
	grant.Facts.Scope.Generation = next.Path.Generation
	grant.Initial.Scope = grant.Facts.Scope
	grant.Current.Scope = grant.Facts.Scope
	for _, same := range []bool{true, false} {
		test := grant
		if same {
			test.Original.SPKI = r.SPKI
		}
		for _, denied := range []bool{true, false} {
			rights := decision.Rights{Renew: decision.Allow, Rekey: decision.Allow}
			if denied {
				test.Initial.Global = rights
			} else {
				test.Initial = grant.Initial
				test.Current.Global = rights
			}
			if _, err = s.ClassifyACME(test, res.Leaf, decision.Exact, clock()); err == nil {
				t.Fatal("generation changed without issue right")
			}
		}
		test.Initial, test.Current = grant.Initial, grant.Current
		authorized, err := s.ClassifyACME(test, res.Leaf, decision.Exact, clock())
		must(t, err)
		if authorized.Original.Operation != Issue || authorized.Original.Previous != id {
			t.Fatal("replacement did not retain issuance link")
		}
	}
	for _, change := range []func(*Authorization){
		func(v *Authorization) { v.Original.Account = digest("foreign"); v.Facts.Account = "foreign" },
		func(v *Authorization) { v.Original.Order = r.Order },
		func(v *Authorization) {
			v.Original.Provisioner = digest("foreign")
			v.Facts.Scope.Provisioner = "foreign"
		},
		func(v *Authorization) { v.Facts.Authorized = false },
		func(v *Authorization) { v.Original.Assignment.Path = r.Path },
	} {
		bad := grant
		change(&bad)
		if _, err = s.ClassifyACME(bad, res.Leaf, decision.Exact, clock()); err == nil {
			t.Fatal("unverified order accepted")
		}
	}
	final, err := s.ClassifyACME(grant, res.Leaf, decision.Exact, clock())
	must(t, err)
	nextID, err := s.Reserve(final.Original)
	must(t, err)
	f, err = g.Describe(s, nextID, d.head, guardBinding(s), final)
	must(t, err)
	if mode == "revoked" {
		revoke := RevocationRequest{
			Issuance: id, Authority: s.config.Site.Authority, Revision: d.head.Number, Epoch: s.config.Epoch,
			At: clock(), Reason: 3, Actor: digest("principal"), Proof: digest("authorization"),
		}
		_, err = g.Revoke(t.Context(), s, crlRevokeGrant(t, s, revoke))
		must(t, err)
		called := false
		_, err = g.Commit(t.Context(), f, func() ([]byte, error) { called = true; return guardSign(d.e3, body) })
		if err == nil || called {
			t.Fatal("revocation did not fence signing")
		}
		return
	}
	_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return guardSign(d.e3, body) })
	must(t, err)
	receipt, err := s.Receipt(nextID)
	must(t, err)
	stored, err := s.ByLeaf(receipt.Leaf)
	must(t, err)
	if stored.Request.Previous != id || stored.Request.Path != d.e3.path || stored.Request.Operation != Issue {
		t.Fatal("new issuer or historical link lost")
	}

}
