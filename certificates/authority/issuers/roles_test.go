// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func subjectIdentity(t *testing.T, der []byte) identity.PublicKey {
	t.Helper()
	k, err := identity.ParseSPKI(der)
	must(t, err)
	return k
}

func TestRoleSeparationAndCleanup(t *testing.T) {
	f := pair(t, composite.MLDSA44Ed25519, true)
	dir, cfg := f.init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	root := issueParent(t, nil, "R", 1)
	intermediate := issueParent(t, &root, "P", 2)
	der := intermediate.issue(t, f, template("E1", 3))
	id := uuid.New()
	pin := sha256.Sum256(root.cert.Raw)
	chain := [][]byte{intermediate.cert.Raw, der}
	if _, err := store.RegisterPath(id, f.source.Reference(), pin, chain, now()); err == nil {
		t.Fatal("unapproved anchor")
	}
	must(t, store.PinAnchor(root.cert.Raw, pin, now()))
	path, err := store.RegisterPath(id, f.source.Reference(), pin, chain, now())
	must(t, err)
	if err := store.RecordParent(path, root.list(t, 1, now(), 0), now(), 0); err == nil {
		t.Fatal("foreign status")
	}
	must(t, store.RecordParent(path, intermediate.list(t, 1, now(), 0), now(), 0))
	if _, err := Open(store, path, f.source, now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired path")
	}
	g := single(t, ec(t))
	if _, err := Open(store, path, g.source, now()); err == nil {
		t.Fatal("other provider")
	}
	other := intermediate.issue(t, g, template("E1", 4))
	if _, err := store.RegisterPath(uuid.New(), g.source.Reference(), pin, [][]byte{intermediate.cert.Raw, other}, now()); err == nil {
		t.Fatal("reserved name reused")
	}
	info, err := composite.ParseSubjectPublicKeyInfo(f.spki, limits())
	must(t, err)
	raw := info.Key().Bytes()
	ed := ed25519.PublicKey(raw[len(raw)-ed25519.PublicKeySize:])
	component, err := x509.MarshalPKIXPublicKey(ed)
	must(t, err)
	unrelated := subjectIdentity(t, g.spki)
	testCases := []struct {
		name  string
		other []identity.PublicKey
		limit int
	}{
		{"unknown roles", nil, 1},
		{"invalid role key", []identity.PublicKey{{}}, 2},
		{"capacity", []identity.PublicKey{unrelated}, 1},
		{"service equals issuer", []identity.PublicKey{subjectIdentity(t, f.spki)}, 2},
		{"isolated component", []identity.PublicKey{subjectIdentity(t, component)}, 2},
		{"parent role", []identity.PublicKey{subjectIdentity(t, intermediate.cert.RawSubjectPublicKeyInfo)}, 2},
		{"root role", []identity.PublicKey{subjectIdentity(t, root.cert.RawSubjectPublicKeyInfo)}, 2},
		{"other role overlap", []identity.PublicKey{unrelated, unrelated}, 3},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := Open(store, path, f.source, now())
			must(t, err)
			signer := h.owner.signer.key
			c, err := NewCatalog([]*Handle{h}, tc.other, tc.limit)
			if !errors.Is(err, ErrConflict) || c != nil || h.take() != nil || signer.prove([]byte("closed")) == nil {
				t.Fatal("conflict allowed or leaked a pair")
			}
		})
	}
	first, err := Open(store, path, f.source, now())
	must(t, err)
	second, err := Open(store, path, f.source, now())
	must(t, err)
	a, b := first.owner.signer.key, second.owner.signer.key
	if _, err := NewCatalog([]*Handle{first, second}, []identity.PublicKey{}, 2); !errors.Is(err, ErrConflict) ||
		a.prove([]byte("first")) == nil || b.prove([]byte("second")) == nil {
		t.Fatal("duplicate or leaked generation")
	}
	h, err := Open(store, path, f.source, now())
	must(t, err)
	pairSigner := h.owner.signer.key
	catalog, err := NewCatalog([]*Handle{h}, []identity.PublicKey{unrelated}, 2)
	must(t, err)
	defer func() { must(t, catalog.Close()) }()
	if _, leaf, err := catalog.Ready(id, now()); err != nil || !leaf {
		t.Fatal("valid service denied")
	}
	compromised := subjectIdentity(t, f.spki)
	must(t, store.RecordRevocation(registry.RevocationRequest{
		CAKey:     &registry.CAKeyRevocation{ID: uuid.New(), SPKI: f.spki, Key: compromised.Digest()},
		Reason:    2,
		Authority: cfg.Site.Authority,
		Epoch:     cfg.Epoch,
		Revision:  cfg.Revision,
		Component: compromised.Components()[1].Digest(),
		Actor:     sha256.Sum256([]byte("test actor")),
		Proof:     sha256.Sum256([]byte("test evidence")),
		At:        now(),
	}))
	if _, _, err := catalog.Ready(id, now()); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted compromised component", err)
	}
	if _, err := Open(store, path, f.source, now()); !errors.Is(err, ErrConflict) {
		t.Fatal("reopened compromised issuer", err)
	}
	must(t, catalog.Retire(id))
	if pairSigner.prove([]byte("after retirement")) == nil {
		t.Fatal("retired signer still functional")
	}
}

func TestDirectAnchorAndHistoricalRoles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	f := single(t, key)
	f.source = Software(f.source.profile, &softkms.SoftKMS{}, f.source.ref, f.source.password)
	dir, cfg := f.init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	tmpl := template("E1", 1)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	must(t, err)
	pin := sha256.Sum256(der)
	must(t, store.PinAnchor(der, pin, now()))
	path, err := store.RegisterPath(uuid.New(), f.source.Reference(), pin, nil, now())
	must(t, err)
	old := issueParent(t, nil, "archived root", 2)
	oldPin := sha256.Sum256(old.cert.Raw)
	must(t, store.PinAnchor(old.cert.Raw, oldPin, now()))
	h, err := Open(store, path, f.source, now())
	must(t, err)
	if _, err := NewCatalog([]*Handle{h}, []identity.PublicKey{subjectIdentity(t, old.cert.RawSubjectPublicKeyInfo)}, 2); !errors.Is(err, ErrConflict) {
		t.Fatal("archived role not protected", err)
	}
	h, err = Open(store, path, f.source, now())
	must(t, err)
	c, err := NewCatalog([]*Handle{h}, []identity.PublicKey{}, 1)
	must(t, err)
	if p, leaf, err := c.Ready(path.Generation, now()); err != nil || p != path || !leaf {
		t.Fatal("direct anchor rejected")
	}
	must(t, c.Close())
}
