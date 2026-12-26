// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestPolicyDocumentPersistence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := revisionRoot(t, s, f)
		raw := []byte("{\"Certificates\":[],\"LifetimeSeconds\":3600}")
		p := revisionInput(f, root.path)
		var err error
		p.Policy, err = PolicyDocumentDigest(raw)
		must(t, err)
		ref, err := s.PrepareRevision(p, clock())
		must(t, err)
		if _, err = s.LoadPolicyDocument(ref); !errors.Is(err, ErrMissing) {
			t.Fatal("missing document substituted", err)
		}
		must(t, s.StorePolicyDocument(ref, raw))
		outcomes := make(chan error, 4)
		for range 4 {
			go func() { outcomes <- s.StorePolicyDocument(ref, raw) }()
		}
		for range 4 {
			must(t, <-outcomes)
		}
		verifyInitial(t, s)
		must(t, s.Close())
		s = f.open(t)
		got, err := s.LoadPolicyDocument(ref)
		must(t, err)
		if !bytes.Equal(got, raw) {
			t.Fatal("policy changed after reopen")
		}
		got[0] = '['
		got, err = s.LoadPolicyDocument(ref)
		must(t, err)
		if !bytes.Equal(got, raw) {
			t.Fatal("reader changed stored policy")
		}
		if err = s.StorePolicyDocument(ref, []byte("{}")); !errors.Is(err, ErrConflict) {
			t.Fatal("different policy accepted", err)
		}
		if err = s.StorePolicyDocument(digest("unknown proposal"), raw); !errors.Is(err, ErrMissing) {
			t.Fatal("unbound policy accepted", err)
		}
		verifyInitial(t, s)
		must(t, s.run(true, func(tx transaction) error {
			return tx.set(s.config.index("policy-document", p.Policy[:]), []byte("{}"))
		}))
		if _, err = s.LoadPolicyDocument(ref); !errors.Is(err, ErrStore) {
			t.Fatal("corrupted policy returned", err)
		}
	})
}

func TestPolicyDocumentEnvelope(t *testing.T) {
	raw := []byte("{}")
	ref, err := PolicyDocumentDigest(raw)
	must(t, err)
	if ref != sha256.Sum256(append([]byte("issuer-policies/v1\x00"), raw...)) {
		t.Fatal("existing policy digest contract changed")
	}
	for _, raw := range [][]byte{
		nil, {}, []byte("null"), []byte("[]"), []byte("{"),
		bytes.Repeat([]byte(" "), MaxRevisionBytes+1),
	} {
		if ref, err := PolicyDocumentDigest(raw); !errors.Is(err, ErrInvalid) || present(ref) {
			t.Fatal("invalid or oversized document accepted", len(raw), err)
		}
	}
	var s *Store
	if err := s.StorePolicyDocument(Digest{}, []byte("{}")); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil store accepted", err)
	}
	if _, err := s.LoadPolicyDocument(Digest{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil reader accepted", err)
	}
}
