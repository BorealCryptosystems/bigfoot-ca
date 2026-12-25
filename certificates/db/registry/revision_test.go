// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func revisionInput(f fixture, path Path) Proposal {
	return Proposal{
		Authority: f.c.Site.Authority, Epoch: f.c.Epoch, Expected: f.c.Revision,
		Approval: digest("authorized change"), Policy: digest("issuer policy"),
		Participants: []uuid.UUID{f.c.Site.Domain},
		Spec: RevisionSpec{
			Issuers: []IssuerSpec{{
				Path: path, KeyRef: f.c.Site.KeyPlan,
				Profile: decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
				State:   decision.Active,
			}},
			Bindings: []IssuerBinding{{Protocol: ACME, Provisioner: "acme", Fixed: path.Generation}},
		},
	}
}

func revisionRoot(t *testing.T, s *Store, f fixture) issuer {
	t.Helper()
	root := ca(t, "Standalone", f.key, nil, 1)
	pin := sha256.Sum256(root.cert.Raw)
	must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
	var err error
	root.path, err = s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, nil, clock())
	must(t, err)
	return root
}

func TestRevisionValidation(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	root := revisionRoot(t, s, f)
	id := root.path.Generation
	p := revisionInput(f, root.path)
	native := IssuerBinding{Protocol: Native, Provisioner: "acme", Allowed: []uuid.UUID{id}, Default: id}
	p.Spec.Bindings = append(p.Spec.Bindings, native)
	_, err := s.PrepareRevision(p, clock())
	must(t, err)
	for _, bad := range []IssuerBinding{
		{}, {Protocol: Native, Provisioner: "name"}, {Protocol: "unexpected", Provisioner: "name", Fixed: id},
		{Protocol: RA, Provisioner: "name", Allowed: []uuid.UUID{id}, Default: id},
		{Protocol: Native, Provisioner: "name", Fixed: id, Default: id},
		{Protocol: ACME, Provisioner: "name", Fixed: id, Allowed: []uuid.UUID{}},
		{Protocol: Native, Provisioner: "name", Allowed: []uuid.UUID{id}, Default: uuid.New()},
		{Protocol: Native, Provisioner: "name", Allowed: []uuid.UUID{id, id}, Default: id},
		{Protocol: Native, Provisioner: "name", Fixed: uuid.New()},
		{Protocol: Native, Provisioner: "bad\x00id", Fixed: id},
		{Protocol: Native, Provisioner: "name ", Fixed: id},
		{Protocol: Native, Provisioner: strings.Repeat("x", MaxProvisionerBytes+1), Fixed: id},
	} {
		p.Spec.Bindings = []IssuerBinding{bad}
		if ValidateRevisionSpec(p.Spec) != ErrInvalid {
			t.Fatal("invalid selector accepted")
		}
	}
	for _, damage := range []func(*Proposal){
		func(p *Proposal) { p.Approval = Digest{} },
		func(p *Proposal) { p.Policy = Digest{} },
		func(p *Proposal) { p.Authority = uuid.New() },
		func(p *Proposal) { p.Expected = math.MaxInt64 },
		func(p *Proposal) { p.Expected++ },
		func(p *Proposal) { p.Epoch++ },
		func(p *Proposal) { p.Previous = digest("wrong base") },
		func(p *Proposal) { p.Participants = nil },
		func(p *Proposal) { p.Participants = []uuid.UUID{uuid.New()} },
		func(p *Proposal) { p.Participants = append(p.Participants, p.Participants[0]) },
		func(p *Proposal) { p.Spec.Issuers = nil },
		func(p *Proposal) { p.Spec.Issuers = append(p.Spec.Issuers, p.Spec.Issuers[0]) },
		func(p *Proposal) { p.Spec.Bindings = append(p.Spec.Bindings, p.Spec.Bindings[0]) },
		func(p *Proposal) { p.Spec.Issuers[0].Profile.Curve = "P-384" },
		func(p *Proposal) { p.Spec.Issuers[0].KeyRef = digest("other key") },
		func(p *Proposal) { p.Spec.Issuers[0].Path.Chain = digest("other path") },
		func(p *Proposal) { p.Spec.Issuers[0].State = decision.Prepared },
		func(p *Proposal) { p.Spec.Issuers[0].MaxAgeSeconds = 1 },
		func(p *Proposal) { p.Spec.Issuers[0].MaxAgeSeconds = math.MaxUint64 },
		func(p *Proposal) { p.Spec.Issuers[0].CRLScope = digest("unregistered") },
		func(p *Proposal) { p.Spec.Issuers[0].ContinuityFrom = id },
		func(p *Proposal) { p.Reversible = []uuid.UUID{id} },
		func(p *Proposal) { p.Closures = []Closure{{Generation: id}} },
	} {
		q := revisionInput(f, root.path)
		damage(&q)
		ref, err := s.PrepareRevision(q, clock())
		if err == nil || present(ref) {
			t.Fatal("invalid proposal stored")
		}
	}
	verifyInitial(t, s)
}

func verifyInitial(t *testing.T, s *Store) {
	t.Helper()
	head, err := s.CurrentRevision()
	if err != nil || head != (Revision{Number: 1}) {
		t.Fatal("preparation changed active revision", err)
	}
}

func TestRevisionPreparation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := revisionRoot(t, s, f)
		p := revisionInput(f, root.path)
		must(t, s.CheckRevisionBase(p))
		type outcome struct {
			ref Digest
			err error
		}
		results := make(chan outcome, 3)
		for _, name := range []string{"one", "two", "one"} {
			q := p
			q.Policy = digest(name)
			go func() {
				ref, err := s.PrepareRevision(q, clock())
				results <- outcome{ref, err}
			}()
		}
		saved := map[Digest]int{}
		for range 3 {
			out := <-results
			must(t, out.err)
			saved[out.ref]++
		}
		if len(saved) != 2 {
			t.Fatal("candidate alias")
		}
		p.Policy = digest("one")
		ref, err := p.Digest()
		must(t, err)
		if saved[ref] != 2 {
			t.Fatal("repeated proposal changed")
		}
		verifyInitial(t, s)
		must(t, s.Close())
		s = f.open(t)
		verifyInitial(t, s)
		got, err := s.LoadProposal(ref)
		must(t, err)
		if !reflect.DeepEqual(p, got) {
			t.Fatal("proposal changed")
		}
		got.Spec.Issuers[0].State = decision.Retired
		got, err = s.LoadProposal(ref)
		if err != nil || !reflect.DeepEqual(p, got) {
			t.Fatal("borrowed storage", err)
		}
		p.Policy = digest("three")
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("proposal", ref[:]), p)
		}))
		if _, err = s.LoadProposal(ref); err != ErrStore {
			t.Fatal("undetected replacement", err)
		}
		verifyInitial(t, s)
	})
}

// Re-encode a printable common name as UTF8String with identical content.
func alternateSubject(t *testing.T, parent, sub issuer) issuer {
	t.Helper()
	var dn pkix.RDNSequence
	rest, err := asn1.Unmarshal(sub.cert.RawSubject, &dn)
	must(t, err)
	if len(rest) != 0 || len(dn) != 1 || len(dn[0]) != 1 {
		t.Fatal("unexpected name")
	}
	dn[0][0].Value = asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(sub.cert.Subject.CommonName)}
	template := *sub.cert
	template.RawSubject, err = asn1.Marshal(dn)
	must(t, err)
	if bytes.Equal(sub.cert.RawSubject, template.RawSubject) {
		t.Fatal("fixture did not change name encoding")
	}
	template.SerialNumber = big.NewInt(19)
	raw, err := x509.CreateCertificate(rand.Reader, &template, parent.cert, &sub.key.PublicKey, parent.key)
	must(t, err)
	cert, err := x509.ParseCertificate(raw)
	must(t, err)
	return issuer{key: sub.key, cert: cert}
}

func TestRevisionPaths(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Offline Root", newKey(t), nil, 1)
		other := ca(t, "New Anchor", newKey(t), nil, 2)
		parent := ca(t, "Parent", newKey(t), &root, 3)
		cross := ca(t, "Parent", parent.key, &other, 4)
		replacement := ca(t, "Different Parent", newKey(t), &other, 5)
		sub := ca(t, "Issuing CA", f.key, &parent, 6)
		recert := alternateSubject(t, parent, sub)
		reparent := ca(t, "Issuing CA", f.key, &replacement, 7)
		next := ca(t, "Successor", newKey(t), &replacement, 8)
		id := uuid.New()
		for _, anchor := range []issuer{root, other} {
			must(t, s.PinAnchor(anchor.cert.Raw, sha256.Sum256(anchor.cert.Raw), clock()))
		}
		path := func(anchor, parent, leaf issuer, gen uuid.UUID, ref Digest) Path {
			v, err := s.RegisterPath(gen, ref, sha256.Sum256(anchor.cert.Raw), [][]byte{parent.cert.Raw, leaf.cert.Raw}, clock())
			must(t, err)
			return v
		}
		orig := path(root, parent, sub, id, f.c.Site.KeyPlan)
		changed := ca(t, "Different", f.key, &parent, 20)
		if _, err := s.RegisterPath(id, f.c.Site.KeyPlan, sha256.Sum256(root.cert.Raw), [][]byte{parent.cert.Raw, changed.cert.Raw}, clock()); err != ErrConflict {
			t.Fatal("changed identity under same generation", err)
		}
		p := revisionInput(f, orig)
		if _, err := s.PrepareRevision(p, clock()); err == nil {
			t.Fatal("missing parent evidence")
		}
		versions := []Path{orig, path(root, parent, recert, id, f.c.Site.KeyPlan), path(other, cross, recert, id, f.c.Site.KeyPlan),
			path(other, replacement, reparent, id, f.c.Site.KeyPlan), path(other, replacement, next, uuid.New(), digest("new key"))}
		want := []PathChange{{}, {NewChain: true, Recertified: true}, {NewChain: true, NewAnchor: true},
			{NewChain: true, NewParent: true, Recertified: true}, {NewChain: true, NewGeneration: true}}
		for i, v := range versions {
			prior := versions[max(0, i-1)]
			delta, err := s.ComparePaths(prior, v)
			if err != nil || delta != want[i] {
				t.Fatalf("change %d: %+v %v", i, delta, err)
			}
			direct := []issuer{parent, parent, cross, replacement, replacement}[i]
			must(t, s.RecordParent(v, parentCRL(t, direct, int64(i+1), clock()), clock(), 60))
			if i == 4 {
				second := p.Spec.Issuers[0]
				second.Path = v
				second.KeyRef = digest("new key")
				p.Spec.Issuers = append(p.Spec.Issuers, second)
			} else {
				p.Spec.Issuers[0].Path = v
				p.Spec.Issuers[0].MaxAgeSeconds = 60
			}
			_, err = s.PrepareRevision(p, clock())
			must(t, err)
			s.now = func() time.Time { return clock().Add(time.Minute) }
			if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
				t.Fatal("stale parent admitted", err)
			}
			s.now = clock
		}
		must(t, s.Close())
		s = f.open(t)
		for _, v := range versions {
			_, err := s.LoadPath(v)
			must(t, err)
		}
		verifyInitial(t, s)
	})
}

func TestRevisionEquivalentNameCRL(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Offline", newKey(t), nil, 1)
		old := ca(t, "Example", f.key, &root, 2)
		current := alternateSubject(t, root, old)
		id := uuid.New()
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		var err error
		old.path, err = s.RegisterPath(id, f.c.Site.KeyPlan, pin, [][]byte{old.cert.Raw}, clock())
		must(t, err)
		scope := crlRegister(t, s, old, crlFirstURL)
		decision, _ := crlIssue(t, s, old, scope, 124)
		original := crlPublish(t, s, old, scope)
		current.path, err = s.RegisterPath(id, f.c.Site.KeyPlan, pin, [][]byte{current.cert.Raw}, clock())
		must(t, err)
		if current.path.Version == old.path.Version {
			t.Fatal("DER version reused")
		}
		must(t, s.RecordParent(current.path, parentCRL(t, root, 1, clock()), clock(), 0))
		p := revisionInput(f, current.path)
		p.Spec.Issuers[0].CRLScope = scope
		_, err = s.PrepareRevision(p, clock())
		must(t, err)
		if h := crlRead(t, s, scope); h.Policy.Owner != old.path {
			t.Fatal("preparation switched signer")
		}
		must(t, s.RefreshCRLPath(scope, old.path, current.path))
		der, err := s.PublishedCRL(scope, clock())
		if err != nil || !bytes.Equal(der, original) {
			t.Fatal("lost list", err)
		}
		must(t, s.RecordRevocation(decision))
		crlPublish(t, s, current, scope)
		h := crlRead(t, s, scope)
		if h.Published.Number != "2" || h.Published.Owner != current.path || h.Published.Covered != 1 {
			t.Fatal("recertification lost publication history")
		}
		ambiguous := *old.cert
		oid := asn1.ObjectIdentifier{2, 5, 4, 3}
		ambiguous.RawSubject, err = asn1.Marshal(pkix.RDNSequence{{
			{Type: oid, Value: "EXAMPLE"},
			{Type: oid, Value: "example"},
		}})
		must(t, err)
		ambiguous.SerialNumber = big.NewInt(22)
		raw, err := x509.CreateCertificate(rand.Reader, &ambiguous, root.cert, &f.key.PublicKey, root.key)
		must(t, err)
		if _, err = s.RegisterPath(id, f.c.Site.KeyPlan, pin, [][]byte{raw}, clock()); err == nil {
			t.Fatal("ambiguous name admitted")
		}
		verifyInitial(t, s)
	})
}
