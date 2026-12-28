// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestCAKeyStatus(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		key := incidentKey(t, e.cert.RawSubjectPublicKeyInfo)
		status, err := s.CAKeyStatus(key)
		must(t, err)
		if status.Authority != f.c.Site.Authority || status.Epoch != f.c.Epoch ||
			status.Revision != f.c.Revision || status.Key != key.Digest() || status.Blocked || status.Version != 0 {
			t.Fatal("incorrect CA preflight", status)
		}
		if _, err := s.CAKeyStatus(identity.PublicKey{}); err != ErrInvalid {
			t.Fatal("empty key accepted", err)
		}
		unknown, _ := plan(t, e, 81, "unknown")
		if _, err := s.CAKeyStatus(incidentKey(t, unknown.SPKI)); err != ErrMissing {
			t.Fatal("unregistered key accepted as CA", err)
		}
		incidentIssue(t, s, e, 81, unknown.SPKI)
		if _, err := s.CAKeyStatus(incidentKey(t, unknown.SPKI)); err != ErrMissing {
			t.Fatal("registered subject accepted as CA", err)
		}
		decision := incidentDecision(s, key)
		must(t, recordTestCARevocation(s, key.RawDER(), decision))
		status, err = s.CAKeyStatus(key)
		must(t, err)
		if !status.Blocked || status.Version != 1 {
			t.Fatal("blocked CA not observable", status)
		}
		shared, pair, alternate := incidentPairs(t)
		must(t, s.run(true, func(tx transaction) error { return s.protectCA(tx, pair) }))
		if _, err := s.CAKeyStatus(pair); err != nil {
			t.Fatal("exact composite CA rejected", err)
		}
		for _, alias := range append([]identity.PublicKey{shared, alternate}, pair.Components()...) {
			if _, err := s.CAKeyStatus(alias); err != ErrMissing {
				t.Fatal("CA component or recombination accepted", err)
			}
		}
		decision = incidentDecision(s, pair)
		decision.Component = pair.Components()[0].Digest()
		must(t, recordTestCARevocation(s, pair.RawDER(), decision))
		status, err = s.CAKeyStatus(pair)
		must(t, err)
		if !status.Blocked || status.Version != 2 {
			t.Fatal("component compromise not reflected", status)
		}
	})
}
