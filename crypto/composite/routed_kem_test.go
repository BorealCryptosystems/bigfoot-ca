// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestRoutedKEMSubjects(t *testing.T) {
	rootDER, root, signer := kemSubjectFixture(t)
	limits := kemLimits()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "KEM issuing CA"},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	pair, err := Generate(MLDSA44Ed25519)
	require.NoError(t, err)
	pairKey, err := pair.PublicKey()
	require.NoError(t, err)
	pairDER, err := CreateCompositeSubjectCertificate(ca, rootDER, pairKey, signer, limits)
	require.NoError(t, err)
	slhProfile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	slh, err := slhdsa.GenerateKey(rand.Reader, slhProfile)
	require.NoError(t, err)
	slhDER, err := CreateSLHSubjectCertificateFromIssuer(ca, rootDER, slh.Public().(*slhdsa.PublicKey), signer, limits)
	require.NoError(t, err)
	dsa, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	dsaDER, err := x509.CreateCertificate(rand.Reader, ca, root, dsa.Public(), signer)
	require.NoError(t, err)

	type issuerCase struct {
		name      string
		der       []byte
		sign      func(*RoutedLeaf) ([]byte, error)
		immediate func(*x509.Certificate, *mlkem.PublicKey) ([]byte, error)
	}
	issuers := []issuerCase{
		{"classic", rootDER, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(signer) },
			func(c *x509.Certificate, k *mlkem.PublicKey) ([]byte, error) {
				return CreateKEMSubjectCertificateFromIssuer(c, rootDER, k, signer, limits)
			}},
		{"mldsa", dsaDER, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(dsa) },
			func(c *x509.Certificate, k *mlkem.PublicKey) ([]byte, error) {
				return CreateKEMSubjectCertificateFromIssuer(c, dsaDER, k, dsa, limits)
			}},
		{"slh", slhDER, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(slh) },
			func(c *x509.Certificate, k *mlkem.PublicKey) ([]byte, error) {
				return CreateKEMSubjectCertificateFromIssuer(c, slhDER, k, slh, limits)
			}},
		{"composite", pairDER, func(p *RoutedLeaf) ([]byte, error) { return p.SignComposite(pair) },
			func(c *x509.Certificate, k *mlkem.PublicKey) ([]byte, error) {
				return CreateCompositeKEMCertificate(c, pairDER, k, pair, limits)
			}},
	}
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		profiles = append(profiles, mlkem.Profile(p))
	}
	require.Len(t, profiles, 15)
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
			private, err := mlkem.Generate(profile)
			require.NoError(t, err)
			defer private.Destroy()
			key, err := private.PublicKey()
			require.NoError(t, err)
			spki, err := mlkem.MarshalSPKI(key)
			require.NoError(t, err)
			for _, issuer := range issuers {
				t.Run(issuer.name, func(t *testing.T) {
					template := &x509.Certificate{
						SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "kem.example"},
						NotBefore: time.Now().UTC().Truncate(time.Second).Add(-time.Minute),
						NotAfter:  root.NotAfter, PublicKey: key, RawSubjectPublicKeyInfo: bytes.Clone(spki),
						KeyUsage: x509.KeyUsageKeyEncipherment, DNSNames: []string{"kem.example"},
					}
					_, err := PrepareRoutedLeaf(template, issuer.der, spki, limits)
					require.Error(t, err)
					plan, err := PrepareRoutedKEMLeaf(template, issuer.der, spki, limits)
					require.NoError(t, err)
					reference, err := issuer.immediate(template, key)
					require.NoError(t, err)
					expected, _, err := ParseKEMSubjectCertificate(reference, limits)
					require.NoError(t, err)
					template.SerialNumber.SetInt64(99)
					clear(template.RawSubjectPublicKeyInfo)
					actual, err := issuer.sign(plan)
					require.NoError(t, err)
					leaf, gotKey, err := ParseKEMSubjectCertificate(actual, limits)
					require.NoError(t, err)
					parent, err := ParseMixedCertificate(issuer.der, limits)
					require.NoError(t, err)
					require.NoError(t, CheckKEMIssuer(leaf, parent))
					require.Equal(t, profile, gotKey.Profile())
					require.Equal(t, spki, leaf.RawSubjectPublicKeyInfo)
					require.Equal(t, expected.RawTBSCertificate, leaf.RawTBSCertificate)
					require.Equal(t, sha256.Sum256(leaf.RawTBSCertificate), plan.TBSHash())
					require.LessOrEqual(t, len(actual), plan.MaxDERSize())
				})
			}
		})
	}
}

func TestRoutedKEMRefusals(t *testing.T) {
	issuerDER, issuer, signer := kemSubjectFixture(t)
	private, err := mlkem.Generate(mlkem.MLKEM768)
	require.NoError(t, err)
	defer private.Destroy()
	key, err := private.PublicKey()
	require.NoError(t, err)
	spki, err := mlkem.MarshalSPKI(key)
	require.NoError(t, err)
	base := &x509.Certificate{
		SerialNumber: big.NewInt(2), PublicKey: key, KeyUsage: x509.KeyUsageKeyEncipherment,
		NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter,
		DNSNames: []string{"kem.example"},
	}
	for name, change := range map[string]func(*x509.Certificate){
		"ca":              func(c *x509.Certificate) { c.IsCA = true },
		"signature-usage": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
		"absent-usage":    func(c *x509.Certificate) { c.KeyUsage = 0 },
		"wrong-key":       func(c *x509.Certificate) { c.PublicKey = signer.Public() },
		"raw-usage": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 15}, Value: []byte{3, 2, 0, 1}}}
		},
		"serial": func(c *x509.Certificate) { c.SerialNumber = big.NewInt(0) },
	} {
		t.Run(name, func(t *testing.T) {
			c := *base
			change(&c)
			plan, err := PrepareRoutedKEMLeaf(&c, issuerDER, spki, kemLimits())
			require.Error(t, err)
			require.Nil(t, plan)
		})
	}
	plan, err := PrepareRoutedKEMLeaf(base, issuerDER, spki, kemLimits())
	require.NoError(t, err)
	_, _, other := kemSubjectFixture(t)
	der, err := plan.Sign(other)
	require.Error(t, err)
	require.Empty(t, der)
	changed := bytes.Clone(spki)
	changed[len(changed)-1] ^= 1
	_, err = PrepareRoutedKEMLeaf(base, issuerDER, changed, kemLimits())
	require.Error(t, err)
}
