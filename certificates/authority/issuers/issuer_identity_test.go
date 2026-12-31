// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestIssuerPublicIdentity(t *testing.T) {
	key := ec(t)
	a, b := single(t, key), single(t, key)
	pinA, pinB := a.source.Reference(), b.source.Reference()
	if pinA == pinB {
		t.Fatal("different local files must have distinct pins")
	}
	if _, err := b.source.BindIssuer(pinA, a.spki); !errors.Is(err, ErrSource) {
		t.Fatal("accepted another replica's pin")
	}
	left, err := a.source.BindIssuer(pinA, a.spki)
	must(t, err)
	right, err := b.source.BindIssuer(pinB, b.spki)
	must(t, err)
	if left.Reference() == pinA || left.Reference() != right.Reference() || left.Reference() == (registry.Digest{}) {
		t.Fatal("common identity mismatch")
	}
	other := single(t, ec(t))
	alt, err := other.source.BindIssuer(other.source.Reference(), a.spki)
	must(t, err)
	if _, err = alt.CreateCSR(nameDER(t, "E2"), other.spki); !errors.Is(err, ErrSource) {
		t.Fatal("public identity replaced")
	}
	if _, err = left.BindIssuer(pinA, other.spki); !errors.Is(err, ErrSource) {
		t.Fatal("rebound a pinned key")
	}
	soft := Software(a.source.profile, &softkms.SoftKMS{}, a.source.ref, a.source.password)
	software, err := soft.BindIssuer(soft.Reference(), a.spki)
	must(t, err)
	if software.Reference() == left.Reference() {
		t.Fatal("provider changed")
	}
	start := single(t, ec(t))
	dir, cfg := start.init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	seed := start.request(t, "E1")
	seed.ID = cfg.Site.Attempt
	_, err = PrepareCSR(store, seed, start.source)
	must(t, err)
	req := a.request(t, "E2")
	req.KeyRef = left.Reference()
	csr, err := PrepareCSR(store, req, left)
	must(t, err)
	again, err := PrepareCSR(store, req, right)
	must(t, err)
	if !bytes.Equal(csr, again) {
		t.Fatal("CSR was not preserved")
	}
	root := issueParent(t, nil, "R2", 1)
	anchor := sha256.Sum256(root.cert.Raw)
	must(t, store.PinAnchor(root.cert.Raw, anchor, now()))
	path, err := store.RegisterPath(req.Generation, req.KeyRef, anchor, [][]byte{root.issue(t, a, template("E2", 2))}, now())
	must(t, err)
	must(t, store.RecordParent(path, root.list(t, 1, now(), 0), now(), 60))
	h, err := Open(store, path, right, now())
	must(t, err)
	must(t, h.Close())
	for _, bad := range []Source{alt, software, b.source} {
		if h, err = Open(store, path, bad, now()); err == nil || h != nil {
			t.Fatal("accepted mismatched key or selection")
		}
	}
}

func TestCompositeIssuerPublicIdentity(t *testing.T) {
	a := pair(t, composite.MLDSA44Ed25519, false)
	b := pair(t, composite.MLDSA44Ed25519, false)
	left, err := a.source.BindIssuer(a.source.Reference(), a.spki)
	must(t, err)
	other, err := a.source.BindIssuer(a.source.Reference(), b.spki)
	must(t, err)
	if left.Reference() == other.Reference() {
		t.Fatal("public keys omitted")
	}
	if _, err = other.CreateCSR(nameDER(t, "E2"), b.spki); err == nil {
		t.Fatal("substituted composite key")
	}
	if _, err = left.CreateCSR(nameDER(t, "E2"), a.spki); err != nil {
		t.Fatal(err)
	}
	if _, err = a.source.BindIssuer(a.source.Reference(), single(t, ec(t)).spki); err == nil {
		t.Fatal("wrong signing profile")
	}
}
