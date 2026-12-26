// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// This fixture supplies the catalog's trusted adapter facts. It exercises
// real keys, catalog, registry and guard, not the separate HTTP PoP verifier.
func kemCatalogFixture(t *testing.T, profile mlkem.Profile) (*nativeSite, registry.Authorization, []byte, *x509.Certificate) {
	t.Helper()
	f, auth, _, leaf := acmeCatalogFixture(t)
	private, err := mlkem.Generate(profile)
	require.NoError(t, err)
	t.Cleanup(private.Destroy)
	key, err := private.PublicKey()
	require.NoError(t, err)
	spki, err := mlkem.MarshalSPKI(key)
	require.NoError(t, err)
	leaf.PublicKey = key
	leaf.RawSubjectPublicKeyInfo = spki
	leaf.KeyUsage = x509.KeyUsageKeyEncipherment
	auth.Original.CSRHash = registry.Digest{}
	auth.Facts.Proof = decision.OrderAndKEM
	auth.Facts.Scope.Subject.Algorithm = decision.Algorithm{Name: string(profile)}
	auth.Facts.Scope.Subject.Usage = leaf.KeyUsage
	auth.Initial.Scope = auth.Facts.Scope
	auth.Current = auth.Initial
	return f, auth, spki, leaf
}

func TestCatalogACMEKEM(t *testing.T) {
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		profiles = append(profiles, mlkem.Profile(p))
	}
	for _, profile := range profiles {
		if !profile.Available() {
			require.NotEqual(t, "1", os.Getenv("BIGFOOT_REQUIRE_OPENSSL"))
			require.True(t, compositekem.Profile(profile) == compositekem.MLKEM768BrainpoolP256 ||
				compositekem.Profile(profile) == compositekem.MLKEM1024BrainpoolP384)
			t.Run(string(profile)+"/unavailable", func(t *testing.T) {
				key, err := mlkem.Generate(profile)
				require.Error(t, err)
				require.Nil(t, key)
			})
			continue
		}
		t.Run(string(profile), func(t *testing.T) {
			f, auth, spki, template := kemCatalogFixture(t, profile)
			classify := func(a registry.Authorization) (registry.Authorization, error) {
				return f.store.ClassifyACME(a, nil, 0, time.Now())
			}
			claimed := false
			dispatch := func(_ context.Context, leafBound, totalBound int) error {
				require.Positive(t, leafBound)
				require.GreaterOrEqual(t, totalBound, leafBound)
				if claimed {
					return errors.New("one-use claim already consumed")
				}
				claimed = true
				return nil
			}
			result, err := f.catalog.IssueACMEKEM(t.Context(), f.g, f.store, f.head, auth, spki, template, classify, dispatch)
			require.NoError(t, err)
			require.True(t, claimed)
			leaf, _, err := composite.ParseKEMSubjectCertificate(result.Leaf, limits())
			require.NoError(t, err)
			path, err := f.store.LoadPath(auth.Original.Path)
			require.NoError(t, err)
			parent, err := composite.ParseMixedCertificate(path.DER[len(path.DER)-1], limits())
			require.NoError(t, err)
			require.NoError(t, composite.CheckKEMIssuer(leaf, parent))
			require.Equal(t, spki, leaf.RawSubjectPublicKeyInfo)
			require.Equal(t, x509.KeyUsageKeyEncipherment, leaf.KeyUsage)
			reserved, err := f.store.ByIntent(registry.ACME, auth.Original.Intent, auth.Original.Principal)
			require.NoError(t, err)
			require.Equal(t, sha256.Sum256(leaf.RawTBSCertificate), reserved.Request.TBSHash)
			again, err := f.g.Deliver(t.Context(), f.store, result.ID, auth.Original.Principal)
			require.NoError(t, err)
			require.Equal(t, result.Leaf, again.Leaf)
			second, err := f.catalog.IssueACMEKEM(t.Context(), f.g, f.store, f.head, auth, spki, template, classify, dispatch)
			require.Error(t, err)
			require.Empty(t, second.Leaf)
		})
	}
}

func TestCatalogACMEKEMRefusals(t *testing.T) {
	for _, field := range []string{"proof", "csr", "key", "usage", "account", "dispatch", "binding", "policy"} {
		t.Run(field, func(t *testing.T) {
			f, auth, spki, template := kemCatalogFixture(t, mlkem.MLKEM768)
			dispatched := false
			dispatch := func(context.Context, int, int) error { dispatched = true; return nil }
			classify := func(a registry.Authorization) (registry.Authorization, error) {
				if field == "binding" {
					a.Original.RequestHash = sha256.Sum256([]byte("other request"))
				}
				return f.store.ClassifyACME(a, nil, 0, time.Now())
			}
			switch field {
			case "proof":
				auth.Facts.Proof = decision.OrderAndCSR
			case "csr":
				auth.Original.CSRHash = sha256.Sum256([]byte("not an unsigned order"))
			case "key":
				spki = append(spki[:0:0], spki...)
				spki[len(spki)-1] ^= 1
			case "usage":
				template.KeyUsage = x509.KeyUsageDigitalSignature
			case "account":
				auth.Original.Account = registry.Digest{}
			case "dispatch":
				dispatch = nil
			case "policy":
				auth.Initial.Global.Issue = decision.Deny
			}
			result, err := f.catalog.IssueACMEKEM(t.Context(), f.g, f.store, f.head, auth, spki, template, classify, dispatch)
			require.Error(t, err)
			require.False(t, dispatched)
			require.Empty(t, result.Leaf)
			_, err = f.store.ByIntent(registry.ACME, auth.Original.Intent, auth.Original.Principal)
			require.ErrorIs(t, err, registry.ErrMissing)
		})
	}
}
