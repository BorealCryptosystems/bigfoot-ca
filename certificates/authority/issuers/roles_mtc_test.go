// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuers

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCatalogSeparatesMTCCosigners(t *testing.T) {
	for _, software := range []bool{false, true} {
		name := "local"
		if software {
			name = "software"
		}
		t.Run(name, func(t *testing.T) {
			f := pair(t, composite.MLDSA44Ed25519, software)
			dir, cfg := f.init(t)
			store, err := registry.Open(dir, cfg)
			must(t, err)
			defer func() { must(t, store.Close()) }()
			root := issueParent(t, nil, "root", 1)
			der := root.issue(t, f, template("E1", 2))
			pin := sha256.Sum256(root.cert.Raw)
			must(t, store.PinAnchor(root.cert.Raw, pin, now()))
			path, err := store.RegisterPath(uuid.New(), f.source.Reference(), pin, [][]byte{der}, now())
			must(t, err)
			must(t, store.RecordParent(path, root.list(t, 1, now(), 0), now(), 0))

			parsed, err := composite.ParseSubjectPublicKeyInfo(f.spki, limits())
			must(t, err)
			shared, err := mldsa.NewPublicKey(mldsa.MLDSA44(),
				parsed.Key().Bytes()[:mldsa.MLDSA44PublicKeySize])
			must(t, err)
			fresh := func() *mldsa.PublicKey {
				key, err := mldsa.GenerateKey(mldsa.MLDSA44())
				must(t, err)
				return key.Public().(*mldsa.PublicKey)
			}
			for _, caRole := range []bool{true, false} {
				ca, mirror := shared, fresh()
				if !caRole {
					ca, mirror = mirror, ca
				}
				a, b, err := certificate.CosignerIdentities(ca, mirror)
				must(t, err)
				h, err := Open(store, path, f.source, now())
				must(t, err)
				catalog, err := NewCatalog([]*Handle{h}, []identity.PublicKey{a, b}, 3)
				if !errors.Is(err, ErrConflict) || catalog != nil || h.take() != nil {
					t.Fatalf("shared MTC component admitted, CA role=%v: %v", caRole, err)
				}
			}
			a, b, err := certificate.CosignerIdentities(fresh(), fresh())
			must(t, err)
			h, err := Open(store, path, f.source, now())
			must(t, err)
			catalog, err := NewCatalog([]*Handle{h}, []identity.PublicKey{a, b}, 3)
			must(t, err)
			if got, active, err := catalog.Ready(path.Generation, now()); err != nil || !active || got != path {
				t.Fatalf("independent MTC roles refused: %v", err)
			}
			must(t, catalog.Close())
		})
	}
}
