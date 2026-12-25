// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestRepeatedKeyInsidePath(t *testing.T) {
	root := issueParent(t, nil, "Root", 1)
	f := single(t, root.key)
	dir, cfg := f.init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	pin := sha256.Sum256(root.cert.Raw)
	must(t, store.PinAnchor(root.cert.Raw, pin, now()))
	// Both certificates have valid signatures and different names. Their
	// public material is identical, violating the offline-parent boundary.
	child := root.issue(t, f, template("E1", 2))
	path, err := store.RegisterPath(uuid.New(), f.source.Reference(), pin, [][]byte{child}, now())
	must(t, err)
	must(t, store.RecordParent(path, root.list(t, 1, now(), 0), now(), 0))
	// A second attempt with an unusable credential must reach the same
	// conflict before a signing handle can even be acquired.
	unusable := f.source
	unusable.password = password(t)
	if _, err := unusable.open(f.spki); !errors.Is(err, ErrSource) {
		t.Fatal("invalid test credential unexpectedly usable", err)
	}
	for _, source := range []Source{f.source, unusable} {
		h, err := Open(store, path, source, now())
		if h != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("shared path material did not fail before key access", err)
		}
	}
}

func TestManagedAncestorConflict(t *testing.T) {
	root := issueParent(t, nil, "E1", 1)
	anchor := single(t, root.key)
	child := pair(t, composite.MLDSA44Ed25519, true)
	dir, cfg := anchor.init(t)
	store, err := registry.Open(dir, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	pin := sha256.Sum256(root.cert.Raw)
	must(t, store.PinAnchor(root.cert.Raw, pin, now()))
	parentPath, err := store.RegisterPath(uuid.New(), anchor.source.Reference(), pin, nil, now())
	must(t, err)
	der := root.issue(t, child, template("E2", 2))
	childPath, err := store.RegisterPath(uuid.New(), child.source.Reference(), pin, [][]byte{der}, now())
	must(t, err)
	must(t, store.RecordParent(childPath, root.list(t, 1, now(), 0), now(), 0))
	// Each generation separately proves possession. Preparing both would
	// place the child's offline parent in the same online signing catalog.
	for _, order := range []string{"parent first", "child first"} {
		t.Run(order, func(t *testing.T) {
			a, err := Open(store, parentPath, anchor.source, now())
			must(t, err)
			b, err := Open(store, childPath, child.source, now())
			must(t, err)
			pairSigner := b.owner.signer.key
			handles := []*Handle{a, b}
			if order == "child first" {
				handles[0], handles[1] = b, a
			}
			c, err := NewCatalog(handles, []identity.PublicKey{}, 2)
			if c != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("managed ancestor accepted", err)
			}
			if a.take() != nil || b.take() != nil || pairSigner.prove([]byte("closed")) == nil {
				t.Fatal("live handle survived failed catalog preparation")
			}
		})
	}
}
