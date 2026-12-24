//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestLocalHierarchy(t *testing.T) {
	const pair = "id-MLDSA44-Ed25519-SHA512"
	const slh = "SLH-DSA-SHA2-128f"
	for _, tc := range []struct{ root, issuer string }{
		{"classic", pair}, {pair, "ML-DSA-65"}, {"ML-DSA-65", "classic"}, {pair, pair},
		{slh, "classic"}, {"classic", slh}, {slh, pair}, {pair, slh},
	} {
		t.Run(tc.root+"/"+tc.issuer, func(t *testing.T) {
			password := []byte(rand.Text())
			defer clear(password)
			newPKI := func() *PKI {
				p := newCompositeTestPKI(t, composite.MLDSA44Ed25519)
				p.options.x509Profile = tc.issuer
				return p
			}
			p := newPKI()
			if err := p.GenerateLocalHierarchy("test", "test", password, tc.root, nil); err != nil {
				t.Fatal(err)
			}
			root := compositePEM(t, p.Files[p.Root[0]])
			child := compositePEM(t, p.Files[p.Intermediate])
			if composite.ValidateMixedTrustAnchor(root, time.Now(), hierarchyDERLimits) != nil || composite.CheckMixedIssuer(child, root, hierarchyDERLimits) != nil {
				t.Fatal("invalid hierarchy")
			}
			checkPKIValidity(t, root, child)
			for _, item := range []struct {
				der     []byte
				profile string
			}{{root, tc.root}, {child, tc.issuer}} {
				parsed, err := composite.ParseMixedCertificate(item.der, hierarchyDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				profile, err := profileOfCA(parsed.PublicKey)
				if err != nil || profile != item.profile {
					t.Fatal("unexpected public key profile")
				}
			}
			if err := p.GenerateKeyPairs(password); err != nil {
				t.Fatal(err)
			}
			if _, err := p.GenerateConfig(); err != nil {
				t.Fatal(err)
			}
			if err := p.WriteFiles(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(p.RootKey[0])
			if err != nil {
				t.Fatal(err)
			}
			input := &LocalRootImport{CertificateDER: root, KeyPath: p.RootKey[0], Password: password}
			second := newPKI()
			if err := second.GenerateLocalHierarchy("other", "test", password, tc.root, input); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(p.RootKey[0])
			if err != nil || !bytes.Equal(before, after) || second.RootKey[0] != p.RootKey[0] || !bytes.Equal(root, compositePEM(t, second.Files[second.Root[0]])) {
				t.Fatal("changed imported root")
			}
			if _, ok := second.Files[input.KeyPath]; ok {
				t.Fatal("root private key copied")
			}
			input.Password = []byte(rand.Text())
			third := newPKI()
			if err := third.GenerateLocalHierarchy("other", "test", password, tc.root, input); err == nil {
				t.Fatal("wrong root credentials accepted")
			}
			if _, err := os.Lstat(third.IntermediateKey); !os.IsNotExist(err) {
				t.Fatal("issuer key created before import was validated")
			}
		})
	}
}
