// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"math"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func validRequest() (Request, Policy) {
	algorithm := Algorithm{Name: "ECDSA", Curve: "P-256"}
	r := Request{
		Scope: Scope{
			Protocol:    Native,
			Provisioner: "fleet",
			Population:  "devices",
			Generation:  [16]byte{1},
			Signer:      algorithm,
			Subject:     Profile{Algorithm: algorithm, Usage: x509.KeyUsageDigitalSignature},
		},
		Intent:       Issue,
		Proof:        SignedRequest,
		Authorized:   true,
		State:        Active,
		SigningReady: true,
		LeafReady:    true,
		SignerKey:    Clear,
		Key:          Clear,
		Now:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	p := Policy{
		Scope:              r.Scope,
		Global:             Rights{Issue: Allow, Renew: Allow, Rekey: Allow, Revoke: Allow},
		CertificateSigning: Permitted,
	}
	return r, p
}

func previous(r Request, relation Relation) *Predecessor {
	link := NativeLink
	if r.Scope.Protocol == ACME {
		link = Exact
	}
	return &Predecessor{
		Link:        link,
		Status:      Current,
		Key:         Clear,
		Provisioner: r.Scope.Provisioner,
		Account:     r.Account,
		Generation:  r.Scope.Generation,
		Subject:     r.Scope.Subject,
		Relation:    relation,
		NotBefore:   r.Now.Add(-time.Hour),
		NotAfter:    r.Now.Add(time.Hour),
	}
}

func asOrder(r *Request, p *Policy) {
	r.Scope.Protocol = ACME
	r.Intent = ""
	r.Proof = OrderAndCSR
	r.Account = "tenant"
	p.Scope = r.Scope
}

func check(t *testing.T, r Request, p Policy, want Operation) {
	t.Helper()
	got := Evaluate(r, p)
	if got.Operation != want || got.Allowed() != (want != "") || (got.Reason == "") != got.Allowed() {
		t.Fatalf("intent %q, proof %d, scope %+v: got %+v, want %q", r.Intent, r.Proof, r.Scope, got, want)
	}
	if repeated := Evaluate(r, p); repeated != got {
		t.Fatalf("different results on same facts: %+v and %+v", got, repeated)
	}
}

func TestMigrationPhases(t *testing.T) {
	rsa2048 := Algorithm{Name: "RSA", Bits: 2048}
	all := Rights{Issue: Allow, Renew: Allow, Rekey: Allow, Revoke: Allow}
	existing := Rights{Issue: Deny, Renew: Allow, Rekey: Deny, Revoke: Allow}
	revocation := Rights{Issue: Deny, Renew: Deny, Rekey: Deny, Revoke: Allow}
	for _, row := range []struct {
		name      string
		algorithm Algorithm
		rights    Rights
		want      [4]bool
	}{
		{"first RSA2048", rsa2048, all, [4]bool{true, true, true, true}},
		{"second RSA2048", rsa2048, existing, [4]bool{false, true, false, true}},
		{"second RSA3072", Algorithm{Name: "RSA", Bits: 3072}, all, [4]bool{true, true, true, true}},
		{"second P256", Algorithm{Name: "ECDSA", Curve: "P-256"}, revocation, [4]bool{false, false, false, true}},
		{"second P384", Algorithm{Name: "ECDSA", Curve: "P-384"}, all, [4]bool{true, true, true, true}},
		{"second MLDSA65", Algorithm{Name: "ML-DSA-65"}, all, [4]bool{true, true, true, true}},
		{"third RSA2048", rsa2048, revocation, [4]bool{false, false, false, true}},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, protocol := range []Protocol{Native, ACME} {
				for i, op := range [...]Operation{Issue, Renew, Rekey, Revoke} {
					r, p := validRequest()
					r.Scope.Subject.Algorithm = row.algorithm
					if row.algorithm.Name == "RSA" {
						r.Scope.Subject.Usage |= x509.KeyUsageKeyEncipherment
					}
					p.Scope = r.Scope
					p.Global = Rights{}
					p.Provisioner = row.rights
					r.Intent = op
					r.Proof = [...]Proof{SignedRequest, Holder, HolderAndNewKey, AuthorizedRevocation}[i]
					if protocol == ACME && op != Revoke {
						asOrder(&r, &p)
					} else {
						r.Scope.Protocol = protocol
						p.Scope = r.Scope
					}
					if op == Renew {
						r.Previous = previous(r, SameKey)
					} else if op == Rekey {
						r.Previous = previous(r, NewKey)
					}
					var want Operation
					if row.want[i] {
						want = op
					}
					check(t, r, p, want)
					r.Proof = 0
					check(t, r, p, "")
				}
			}
		})
	}
}

func TestScopeAndCeilings(t *testing.T) {
	r, p := validRequest()
	if (Result{}).Allowed() {
		t.Fatal("zero decision granted")
	}
	check(t, r, Policy{}, "")
	p.Global = Rights{}
	check(t, r, p, "")
	p.Provisioner.Issue = Allow
	check(t, r, p, Issue)
	p.Global.Issue = Deny
	check(t, r, p, "")
	p.Global.Issue = Allow
	p.Provisioner.Issue = Deny
	check(t, r, p, "")
	p.Provisioner.Issue = Inherit
	check(t, r, p, Issue)
	p.Population.Issue = Deny
	p.Issuer.Issue = Allow
	check(t, r, p, "")
	for _, change := range []func(*Request){
		func(r *Request) { r.Scope.Provisioner = "another" },
		func(r *Request) { r.Scope.Population = "another" },
		func(r *Request) { r.Scope.Generation[0] = 2 },
		func(r *Request) { r.Scope.Signer.Curve = "P-521" },
		func(r *Request) { r.Scope.Subject.Algorithm.Curve = "P-521" },
		func(r *Request) { r.Scope.Subject.Usage |= x509.KeyUsageKeyAgreement },
		func(r *Request) { r.Scope.Subject.Extended = 1 << x509.ExtKeyUsageClientAuth },
		func(r *Request) { r.Scope.Protocol = ACME },
		func(r *Request) { r.Authorized = false },
		func(r *Request) { r.Intent = "approve" },
		func(r *Request) { r.Now = time.Time{} },
		func(r *Request) { r.LeafReady = false },
		func(r *Request) { r.SigningReady = false },
		func(r *Request) { r.SignerKey = Blocked },
		func(r *Request) { r.Key = WrongRole },
		func(r *Request) { r.Key = 0 },
		func(r *Request) { r.Proof = Holder },
		func(r *Request) { r.Proof = OrderAndCSR },
	} {
		r, p := validRequest()
		change(&r)
		check(t, r, p, "")
	}
}

func TestReplacement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Request, *Policy)
		want   Operation
	}{
		{"same", func(*Request, *Policy) {}, Renew},
		{"new key", func(r *Request, p *Policy) { r.Previous.Relation = NewKey }, Rekey},
		{"curve", func(r *Request, p *Policy) { r.Previous.Subject.Algorithm.Curve = "P-384" }, Issue},
		{"usage", func(r *Request, p *Policy) { r.Previous.Subject.Extended = 1 << x509.ExtKeyUsageClientAuth }, Issue},
		{"generation", func(r *Request, p *Policy) { r.Previous.Generation[0] = 2 }, Issue},
		{"target rights", func(r *Request, p *Policy) {
			r.Previous.Generation[0] = 2
			p.Global.Issue = Deny
		}, ""},
		{"without link", func(r *Request, p *Policy) { r.Previous = nil }, Issue},
		{"without link blocked", func(r *Request, p *Policy) {
			r.Previous = nil
			r.Key = Blocked
		}, ""},
		{"invalid", func(r *Request, p *Policy) { r.Previous.Link = 0 }, ""},
		{"native link", func(r *Request, p *Policy) { r.Previous.Link = NativeLink }, ""},
		{"overlap by default", func(r *Request, p *Policy) { r.Previous.Link = Overlap }, ""},
		{"explicit overlap", func(r *Request, p *Policy) {
			r.Previous.Link = Overlap
			p.AllowOverlap = true
		}, Renew},
		{"unauthorized addition", func(r *Request, p *Policy) {
			r.Previous.Link = Overlap
			p.AllowOverlap = true
			r.Authorized = false
		}, ""},
		{"account", func(r *Request, p *Policy) { r.Previous.Account = "foreign" }, ""},
		{"provisioner", func(r *Request, p *Policy) { r.Previous.Provisioner = "foreign" }, ""},
		{"missing key", func(r *Request, p *Policy) { r.Previous.Relation = 0 }, ""},
		{"revoked", func(r *Request, p *Policy) { r.Previous.Status = Revoked }, ""},
		{"revoked new", func(r *Request, p *Policy) {
			r.Previous.Status = Revoked
			r.Previous.Relation = NewKey
		}, Issue},
		{"revoked new denied", func(r *Request, p *Policy) {
			r.Previous.Status = Revoked
			r.Previous.Relation = NewKey
			p.Global.Issue = Deny
		}, ""},
		{"wrong proof", func(r *Request, p *Policy) { r.Proof = OrderAndKEM }, ""},
		{"claimed operation", func(r *Request, p *Policy) { r.Intent = Renew }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p := validRequest()
			asOrder(&r, &p)
			r.Previous = previous(r, SameKey)
			tc.change(&r, &p)
			check(t, r, p, tc.want)
		})
	}
}

func TestNativeDoesNotReclassify(t *testing.T) {
	for _, op := range []Operation{Renew, Rekey} {
		r, p := validRequest()
		r.Intent, r.Proof = op, Holder
		relation, other := SameKey, NewKey
		if op == Rekey {
			r.Proof = HolderAndNewKey
			relation, other = other, relation
		}
		check(t, r, p, "")
		r.Previous = previous(r, relation)
		check(t, r, p, op)
		r.Previous.Relation = other
		check(t, r, p, "")
		r.Previous = previous(r, relation)
		r.Previous.Generation[0] = 2
		check(t, r, p, "")
		r.Previous = previous(r, relation)
		r.Previous.Subject.Usage |= x509.KeyUsageKeyAgreement
		check(t, r, p, "")
		r.Previous = previous(r, relation)
		r.Previous.Status = Revoked
		check(t, r, p, "")
		r.Previous = previous(r, relation)
		r.Proof = SignedRequest
		check(t, r, p, "")
	}
}

func TestGraceBoundaries(t *testing.T) {
	r, p := validRequest()
	r.Intent, r.Proof = Renew, Holder
	r.Previous = previous(r, SameKey)
	r.Now = r.Previous.NotBefore.Add(-time.Nanosecond)
	check(t, r, p, "")
	r.Now = r.Previous.NotBefore
	check(t, r, p, Renew)
	r.Now = r.Previous.NotAfter
	check(t, r, p, Renew)
	r.Now = r.Now.Add(time.Nanosecond)
	check(t, r, p, "")
	p.GraceSeconds, p.MaxGraceSeconds = 2, 2
	check(t, r, p, Renew)
	r.Now = r.Previous.NotAfter.Add(2 * time.Second)
	check(t, r, p, Renew)
	r.Now = r.Now.Add(time.Nanosecond)
	check(t, r, p, "")
	r.Now = r.Previous.NotAfter
	p.GraceSeconds = 3
	check(t, r, p, "")
	p.GraceSeconds = -1
	check(t, r, p, "")
	p.GraceSeconds, p.MaxGraceSeconds = math.MaxInt64, math.MaxInt64
	check(t, r, p, "")
	p.GraceSeconds = 1
	r.Previous.NotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	check(t, r, p, "")
}

func TestSubjectsAndSigners(t *testing.T) {
	algorithms := []Algorithm{
		{Name: "RSA", Bits: 2048}, {Name: "ECDSA", Curve: "P-521"}, {Name: "Ed25519"},
		{Name: "ML-DSA-44"}, {Name: "ML-DSA-65"}, {Name: "ML-DSA-87"},
	}
	for _, profile := range slhdsa.Profiles() {
		algorithms = append(algorithms, Algorithm{Name: profile.String()})
	}
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		algorithms = append(algorithms, Algorithm{Name: name})
	}
	kems := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
	for _, profile := range compositekem.Profiles() {
		kems = append(kems, string(profile))
	}
	if len(algorithms) != 48 || len(kems) != 15 {
		t.Fatalf("unexpected catalog sizes %d, %d", len(algorithms), len(kems))
	}
	for _, signer := range algorithms {
		r, p := validRequest()
		r.Scope.Signer = signer
		for _, subject := range algorithms {
			r.Scope.Subject.Algorithm = subject
			p.Scope = r.Scope
			check(t, r, p, Issue)
		}
		asOrder(&r, &p)
		for _, subject := range kems {
			r.Scope.Subject = Profile{Algorithm: Algorithm{Name: subject}, Usage: x509.KeyUsageKeyEncipherment}
			p.Scope = r.Scope
			r.Proof = OrderAndCSR
			check(t, r, p, "")
			r.Proof = OrderAndKEM
			check(t, r, p, Issue)
			r.Previous = previous(r, SameKey)
			check(t, r, p, Renew)
			r.Previous.Relation = NewKey
			check(t, r, p, Rekey)
			r.Previous = nil
		}
	}
}
