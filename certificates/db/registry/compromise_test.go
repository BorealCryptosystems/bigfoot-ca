// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func incidentKey(t *testing.T, spki []byte) identity.PublicKey {
	t.Helper()
	key, err := identity.ParseSPKI(spki)
	must(t, err)
	return key
}

func incidentDecision(s *Store, key identity.PublicKey) CompromiseDeclaration {
	return CompromiseDeclaration{
		ID:        uuid.New(),
		Authority: s.config.Site.Authority,
		Epoch:     s.config.Epoch,
		Revision:  s.config.Revision,
		Key:       key.Digest(),
		Actor:     digest("authorized operator"),
		Proof:     digest("attribution"),
		At:        clock(),
	}
}

func incidentStatus(t *testing.T, s *Store, key identity.PublicKey, blocked bool) KeyStatus {
	t.Helper()
	status, err := s.KeyStatus(key)
	must(t, err)
	if status.Blocked != blocked || (status.Version > 0) != blocked || status.Key != key.Digest() {
		t.Fatal("wrong key state")
	}
	return status
}

func incidentIssue(t *testing.T, s *Store, e issuer, serial uint64, spki []byte) uuid.UUID {
	t.Helper()
	r, tbs := planWithKey(t, e, serial, "incident"+strconv.FormatUint(serial, 10), spki)
	id, err := s.Reserve(r)
	must(t, err)
	must(t, s.Complete(id, sign(t, e, tbs), clock()))
	return id
}

// Two real public pairs with different ML-DSA keys and the same Ed25519
// component. Construct only public data, without unwrapping a private key.
func incidentPairs(t *testing.T) (identity.PublicKey, identity.PublicKey, identity.PublicKey) {
	t.Helper()
	generate := func() []byte {
		key, err := composite.Generate(composite.MLDSA44Ed25519)
		must(t, err)
		defer key.Destroy()
		pub, err := key.PublicKey()
		must(t, err)
		return pub.Bytes()
	}
	a, b := generate(), generate()
	shared := a[len(a)-ed25519.PublicKeySize:]
	copy(b[len(b)-ed25519.PublicKeySize:], shared)
	pair := func(raw []byte) identity.PublicKey {
		public, err := composite.ParsePublicKey(composite.MLDSA44Ed25519, raw)
		must(t, err)
		der, err := composite.MarshalSubjectPublicKeyInfo(public, derLimits())
		must(t, err)
		return incidentKey(t, der)
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(shared))
	must(t, err)
	return incidentKey(t, der), pair(a), pair(b)
}

func incidentInventory(t *testing.T, s *Store, ref CompromiseRef, want []uuid.UUID) {
	t.Helper()
	var cursor ImpactCursor
	seen := make(map[uuid.UUID]bool)
	for page := 0; ; page++ {
		if page > 3*len(want)+1 {
			t.Fatal("non-progressing cursor")
		}
		items, next, err := s.KeyImpacts(ref, cursor, 1)
		must(t, err)
		if len(items) > 1 {
			t.Fatal("page limit exceeded")
		}
		for _, item := range items {
			receipt, err := s.Receipt(item.ID)
			must(t, err)
			v, err := s.Resolve(item.Serial, item.Generation)
			must(t, err)
			if seen[item.ID] || receipt.Fingerprint != item.Fingerprint || v.ID != item.ID {
				t.Fatal("duplicate or inconsistent impact")
			}
			seen[item.ID] = true
		}
		if next == (ImpactCursor{}) {
			break
		}
		cursor = next
	}
	if len(seen) != len(want) {
		t.Fatal("unexpected inventory size", len(seen))
	}
	for _, id := range want {
		if !seen[id] {
			t.Fatal("missing impacted certificate")
		}
	}
}

func TestCompromisePropagation(t *testing.T) {
	shared, c, d := incidentPairs(t)
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		keys := []identity.PublicKey{shared, shared, c, d}
		var ids []uuid.UUID
		for i, key := range keys {
			ids = append(ids, incidentIssue(t, s, e, 11+uint64(i), key.RawDER()))
		}
		before := incidentStatus(t, s, c, false)
		must(t, s.CheckNonCAKey(c))
		decision := incidentDecision(s, shared)
		must(t, blockTestSubject(s, shared.RawDER(), decision))
		ref := CompromiseRef{Source: RevocationCompromise, ID: decision.ID}
		if err := blockTestSubject(s, shared.RawDER(), decision); err != ErrConflict {
			t.Fatal("duplicate decision accepted", err)
		}
		must(t, s.Close())
		s = f.open(t)
		record, err := s.Compromise(ref)
		must(t, err)
		if record.Declaration != decision || record.Version != 1 || !bytes.Equal(record.SPKI, shared.RawDER()) {
			t.Fatal("audit did not survive reopen")
		}
		incidentInventory(t, s, ref, ids)
		if err := s.run(true, func(tx transaction) error { return s.checkKey(tx, c, before) }); err != ErrConflict {
			t.Fatal("stale clean preflight was accepted", err)
		}
		for i, key := range keys {
			incidentStatus(t, s, key, true)
			if err := s.CheckNonCAKey(key); err != ErrConflict {
				t.Fatal("compromised material admitted", err)
			}
			r, _ := planWithKey(t, e, 40+uint64(i), "blocked"+strconv.Itoa(i), key.RawDER())
			r.Account = digest("other account")
			if _, err := s.Reserve(r); err != ErrConflict {
				t.Fatal("blocked under another account", err)
			}
			if _, err := s.Resolve(r.Serial, uuid.Nil); err != ErrMissing {
				t.Fatal("denied request consumed a serial")
			}
		}
		fresh, _ := plan(t, e, 99, "healthy")
		if _, err := s.Reserve(fresh); err != nil {
			t.Fatal("disjoint issue refused", err)
		}
		// A second declaration can identify the whole pair independently.
		whole := incidentDecision(s, c)
		if err := blockTestSubject(s, c.RawDER(), whole); err != ErrConflict {
			t.Fatal("stale administrative preflight accepted", err)
		}
		whole.KeyVersion = incidentStatus(t, s, c, true).Version
		must(t, blockTestSubject(s, c.RawDER(), whole))
		incidentStatus(t, s, c.Components()[0], true)
		incidentStatus(t, s, d.Components()[0], false)
		if incidentStatus(t, s, d, true).Version != 2 {
			t.Fatal("shared component version stale")
		}
		incidentInventory(t, s, CompromiseRef{Source: RevocationCompromise, ID: whole.ID}, ids)
	})
}

func TestCompromiseSelectedComponent(t *testing.T) {
	shared, c, d := incidentPairs(t)
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		affected := incidentIssue(t, s, e, 21, c.RawDER())
		incidentIssue(t, s, e, 22, d.RawDER())
		claim := incidentDecision(s, c)
		claim.Component = d.Components()[0].Digest()
		if err := blockTestSubject(s, c.RawDER(), claim); err != ErrInvalid {
			t.Fatal("unrelated component accepted", err)
		}
		claim.Component = c.Components()[0].Digest()
		must(t, blockTestSubject(s, c.RawDER(), claim))
		incidentStatus(t, s, c, true)
		incidentStatus(t, s, shared, false)
		incidentStatus(t, s, d, false)
		incidentIssue(t, s, e, 23, shared.RawDER())
		incidentInventory(t, s, CompromiseRef{Source: RevocationCompromise, ID: claim.ID}, []uuid.UUID{affected})
	})
}

func TestCompromiseCA(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		subject, _ := plan(t, e, 31, "subject")
		id := incidentIssue(t, s, e, 31, subject.SPKI)
		key := incidentKey(t, e.cert.RawSubjectPublicKeyInfo)
		decision := incidentDecision(s, key)
		if err := s.CheckNonCAKey(key); err != ErrConflict {
			t.Fatal("issuer used for another role", err)
		}
		if err := blockTestSubject(s, key.RawDER(), decision); err != ErrMissing {
			t.Fatal("remote CA compromise", err)
		}
		for _, change := range []func(*CompromiseDeclaration){
			func(d *CompromiseDeclaration) { d.Key = digest("other") },
			func(d *CompromiseDeclaration) { d.Authority = uuid.New() },
			func(d *CompromiseDeclaration) { d.Epoch++ },
			func(d *CompromiseDeclaration) { d.Revision++ },
			func(d *CompromiseDeclaration) { d.Actor = Digest{} },
			func(d *CompromiseDeclaration) { d.Proof = Digest{} },
			func(d *CompromiseDeclaration) { d.At = d.At.AddDate(-3000, 0, 0) },
		} {
			bad := decision
			change(&bad)
			if err := recordTestCARevocation(s, key.RawDER(), bad); err != ErrInvalid {
				t.Fatal("invalid confirmation", err)
			}
		}
		incidentStatus(t, s, key, false)
		must(t, recordTestCARevocation(s, key.RawDER(), decision))
		ref := CompromiseRef{Source: LocalCACompromise, ID: decision.ID}
		incidentInventory(t, s, ref, []uuid.UUID{id})
		incidentStatus(t, s, key, true)
		r, _ := plan(t, e, 32, "blocked-ca")
		if _, err := s.Reserve(r); err != ErrConflict {
			t.Fatal("compromised issuer allowed new reservation", err)
		}
		if _, err := s.LoadPath(e.path); err != nil {
			t.Fatal("historical path unavailable", err)
		}
		chain, err := s.LoadPath(e.path)
		must(t, err)
		if _, err := s.RegisterPath(e.path.Generation, f.c.Site.KeyPlan, sha256.Sum256(chain.DER[0]), chain.DER[1:], clock()); err != ErrConflict {
			t.Fatal("re-registered blocked CA", err)
		}
		next := ca(t, "Independent CA", newKey(t), nil, 70)
		pin := sha256.Sum256(next.cert.Raw)
		must(t, s.PinAnchor(next.cert.Raw, pin, clock()))
		next.path, err = s.RegisterPath(uuid.New(), digest("independent"), pin, nil, clock())
		must(t, err)
		incidentIssue(t, s, next, 33, r.SPKI)
	})
}

func TestCompromiseCAAliases(t *testing.T) {
	shared, c, d := incidentPairs(t)
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		must(t, s.run(true, func(tx transaction) error { return s.protectCA(tx, c) }))
		for _, key := range []identity.PublicKey{shared, c, d} {
			if err := s.CheckNonCAKey(key); err != ErrConflict {
				t.Fatal("cross-role alias escaped", err)
			}
			if err := blockTestSubject(s, key.RawDER(), incidentDecision(s, key)); err != ErrMissing {
				t.Fatal("remote CA alias accepted", err)
			}
			r, _ := planWithKey(t, e, 51, "alias", key.RawDER())
			if _, err := s.Reserve(r); err != ErrConflict {
				t.Fatal("cross-role reservation accepted", err)
			}
		}
		// Reject an empty guard and malformed DER.

		if err := s.CheckNonCAKey(identity.PublicKey{}); err != ErrInvalid {
			t.Fatal("zero key accepted")
		}
		if err := recordTestCARevocation(s, asn1.NullBytes, incidentDecision(s, c)); err != ErrInvalid {
			t.Fatal("malformed SPKI accepted")
		}
		must(t, recordTestCARevocation(s, c.RawDER(), incidentDecision(s, c)))
		incidentStatus(t, s, shared, true)
		incidentStatus(t, s, d, true)
	})
}

// Unit-level exercise of the key guard, independently of protocol adapters.
// End-to-end revocation coverage uses Guard.Revoke and RecordRevocation.
func blockTestSubject(s *Store, spki []byte, d CompromiseDeclaration) error {
	key, err := identity.ParseSPKI(spki)
	if err != nil {
		return ErrInvalid
	}
	return s.withBlock(key, d.Component, func() error {
		return s.run(true, func(tx transaction) error {
			return s.blockKey(tx, key, d, RevocationCompromise)
		})
	})
}

func recordTestCARevocation(s *Store, spki []byte, d CompromiseDeclaration) error {
	return s.RecordRevocation(RevocationRequest{
		CAKey:     &CAKeyRevocation{ID: d.ID, SPKI: spki, Key: d.Key, Version: d.KeyVersion},
		Authority: d.Authority, Epoch: d.Epoch, Revision: d.Revision,
		Reason: 2, At: d.At, Actor: d.Actor, Proof: d.Proof, Component: d.Component,
	})
}
