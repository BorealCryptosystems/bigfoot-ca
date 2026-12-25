// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestRoutedMixedSignatures(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	parent, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	root, base, _ := routedTemplate(t, parent)
	limits := kemLimits()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "signature issuer"},
		NotBefore:    root.NotBefore, NotAfter: root.NotAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	pair, err := Generate(MLDSA44Ed25519)
	check(err)
	pub, err := pair.PublicKey()
	check(err)
	pairDER, err := CreateCompositeSubjectCertificate(template, root.Raw, pub, parent, limits)
	check(err)
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	check(err)
	slh, err := slhdsa.GenerateKey(rand.Reader, profile)
	check(err)
	template.SerialNumber = big.NewInt(21)
	slhDER, err := CreateSLHSubjectCertificateFromIssuer(template, root.Raw, slh.Public().(*slhdsa.PublicKey), parent, limits)
	check(err)
	for _, tc := range []struct {
		name    string
		issuer  []byte
		subject crypto.PublicKey
		sign    func(*RoutedLeaf) ([]byte, error)
		wrong   func(*RoutedLeaf) ([]byte, error)
	}{
		{"composite-slh", pairDER, slh.Public(), func(p *RoutedLeaf) ([]byte, error) { return p.SignComposite(pair) }, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(slh) }},
		{"slh-composite", slhDER, pub, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(slh) }, func(p *RoutedLeaf) ([]byte, error) { return p.SignComposite(pair) }},
		{"classic-composite", root.Raw, pub, func(p *RoutedLeaf) ([]byte, error) { return p.Sign(parent) }, func(p *RoutedLeaf) ([]byte, error) { return p.SignComposite(pair) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpl := *base
			tpl.PublicKey = tc.subject
			spki, err := mixedSigningSPKI(tc.subject, limits)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := PrepareRoutedLeaf(&tpl, tc.issuer, spki, limits)
			if err != nil {
				t.Fatal(err)
			}
			if der, err := tc.wrong(plan); err == nil || len(der) != 0 {
				t.Fatal("accepted unrelated issuer")
			}
			narrow := limits
			narrow.MaxBytes = plan.MaxDERSize() - 1
			if _, err := PrepareRoutedLeaf(&tpl, tc.issuer, spki, narrow); err == nil {
				t.Fatal("accepted insufficient signature budget")
			}
			der, err := tc.sign(plan)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := ParseMixedCertificate(der, limits)
			if err != nil || !bytes.Equal(cert.RawSubjectPublicKeyInfo, spki) || sha256.Sum256(cert.RawTBSCertificate) != plan.TBSHash() ||
				len(der) > plan.MaxDERSize() || CheckMixedIssuer(der, tc.issuer, limits) != nil {
				t.Fatal("signed result does not match plan")
			}
		})
	}
}
