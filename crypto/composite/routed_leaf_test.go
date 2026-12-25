// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func routedTemplate(t *testing.T, key crypto.Signer) (*x509.Certificate, *x509.Certificate, []byte) {
	t.Helper()
	issuer, list := unsignedCRLIssuer(t, key, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	subject, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(subject.Public())
	if err != nil {
		t.Fatal(err)
	}
	return issuer, &x509.Certificate{
		SerialNumber:          new(big.Int).Lsh(big.NewInt(1), 158),
		Subject:               pkix.Name{CommonName: "routed.example"},
		PublicKey:             subject.Public(),
		NotBefore:             list.ThisUpdate.Add(-time.Minute),
		NotAfter:              list.NextUpdate,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"routed.example"},
		CRLDistributionPoints: []string{"https://example.test/list"},
		ExtraExtensions:       []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: []byte{5, 0}}},
	}, spki
}

func TestRoutedNativeSignatures(t *testing.T) {
	check := func(key crypto.Signer, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		algorithms := []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm}
		if _, ok := key.(*rsa.PrivateKey); ok {
			algorithms = append(algorithms, x509.SHA256WithRSAPSS)
		}
		for _, alg := range algorithms {
			issuer, leaf, spki := routedTemplate(t, key)
			leaf.SignatureAlgorithm = alg
			issuerBytes := bytes.Clone(issuer.Raw)
			plan, err := PrepareRoutedLeaf(leaf, issuerBytes, spki, kemLimits())
			if err != nil {
				t.Fatalf("prepare %T algorithm %v: %v", key, alg, err)
			}
			reference, err := x509.CreateCertificate(rand.Reader, leaf, issuer, leaf.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := x509.ParseCertificate(reference)
			if err != nil {
				t.Fatal(err)
			}
			clear(issuerBytes)
			clear(spki)
			clear(leaf.ExtraExtensions[0].Value)
			leaf.SerialNumber.SetInt64(1)
			der, err := plan.Sign(key)
			if err != nil {
				t.Fatalf("sign %T algorithm %v: %v", key, alg, err)
			}
			got, err := x509.ParseCertificate(der)
			if err != nil || got.CheckSignatureFrom(issuer) != nil || len(der) > plan.MaxDERSize() ||
				plan.TBSHash() != sha256.Sum256(got.RawTBSCertificate) || !bytes.Equal(got.RawTBSCertificate, expected.RawTBSCertificate) {
				t.Fatalf("TBS or signature differs from native X.509 for %T algorithm %v", key, alg)
			}
		}
	}
	check(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	check(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	check(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
	check(rsa.GenerateKey(rand.Reader, 2048))
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	check(ed, err)
	check(mldsa.GenerateKey(mldsa.MLDSA44()))
	check(mldsa.GenerateKey(mldsa.MLDSA65()))
	check(mldsa.GenerateKey(mldsa.MLDSA87()))
}

func TestRoutedRefusals(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, template, spki := routedTemplate(t, key)
	plan, err := PrepareRoutedLeaf(template, issuer.Raw, spki, kemLimits())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []crypto.Signer{nil, (*ecdsa.PrivateKey)(nil), other} {
		if der, err := plan.Sign(signer); err == nil || len(der) != 0 {
			t.Fatal("accepted invalid signing key")
		}
	}
	for name, change := range map[string]func(*x509.Certificate){
		"nil-key": func(c *x509.Certificate) { c.PublicKey = (*ecdsa.PublicKey)(nil) },
		"key":     func(c *x509.Certificate) { c.PublicKey = other.Public() },
		"spki":    func(c *x509.Certificate) { c.RawSubjectPublicKeyInfo = issuer.RawSubjectPublicKeyInfo },
		"ca":      func(c *x509.Certificate) { c.IsCA = true },
		"serial":  func(c *x509.Certificate) { c.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 159) },
		"zero":    func(c *x509.Certificate) { c.SerialNumber = new(big.Int) },
		"usage": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 15}, Value: []byte{3, 2, 5, 32}}}
		},
		"critical": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
		},
		"algorithm": func(c *x509.Certificate) { c.SignatureAlgorithm = x509.PureEd25519 },
		"validity":  func(c *x509.Certificate) { c.NotAfter = c.NotBefore },
	} {
		leaf := *template
		change(&leaf)
		if got, err := PrepareRoutedLeaf(&leaf, issuer.Raw, spki, kemLimits()); err == nil || got != nil {
			t.Fatalf("accepted %s", name)
		}
	}
	for _, raw := range [][]byte{nil, issuer.Raw[:len(issuer.Raw)-1]} {
		if got, err := PrepareRoutedLeaf(template, raw, spki, kemLimits()); err == nil || got != nil {
			t.Fatal("accepted malformed issuer")
		}
	}
	budget := kemLimits()
	budget.MaxBytes = plan.MaxDERSize() - 1
	if got, err := PrepareRoutedLeaf(template, issuer.Raw, spki, budget); err == nil || got != nil {
		t.Fatal("accepted insufficient DER budget")
	}
}

func TestRoutedRSAIssuerDefault(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer, leaf, spki := routedTemplate(t, key)
	issuer.SignatureAlgorithm = x509.SHA384WithRSAPSS
	parentDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.SHA256WithRSA} {
		leaf.SignatureAlgorithm = alg
		plan, err := PrepareRoutedLeaf(leaf, parentDER, spki, kemLimits())
		if err != nil {
			t.Fatal(err)
		}
		signed, err := plan.Sign(key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(signed)
		expected := alg
		if alg == x509.UnknownSignatureAlgorithm {
			expected = issuer.SignatureAlgorithm
		}
		if err != nil || cert.SignatureAlgorithm != expected || cert.CheckSignatureFrom(issuer) != nil {
			t.Fatal("incorrect RSA signature scheme")
		}
	}
}

func TestRoutedRawNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, leaf, spki := routedTemplate(t, key)
	leaf.RawSubject, err = marshalName(nil, leaf.Subject, kemLimits())
	if err != nil {
		t.Fatal(err)
	}
	names, err := marshalGeneralNames(leaf.DNSNames, nil, nil, nil, kemLimits())
	if err != nil {
		t.Fatal(err)
	}
	leaf.ExtraExtensions = append(leaf.ExtraExtensions, pkix.Extension{Id: []int{2, 5, 29, 17}, Value: names})
	if _, err = PrepareRoutedLeaf(leaf, issuer.Raw, spki, kemLimits()); err != nil {
		t.Fatal(err)
	}
	different := *leaf
	different.ExtraExtensions = append([]pkix.Extension{leaf.ExtraExtensions[1]}, leaf.ExtraExtensions...)
	if plan, err := PrepareRoutedLeaf(&different, issuer.Raw, spki, kemLimits()); err == nil || plan != nil {
		t.Fatal("accepted two SANs")
	}
	different = *leaf
	different.Subject.CommonName = "other.example"
	if plan, err := PrepareRoutedLeaf(&different, issuer.Raw, spki, kemLimits()); err == nil || plan != nil {
		t.Fatal("raw subject replaced authorized subject")
	}
	for _, dns := range [][]string{nil, {"other.example"}} {
		different = *leaf
		different.DNSNames = dns
		if plan, err := PrepareRoutedLeaf(&different, issuer.Raw, spki, kemLimits()); err == nil || plan != nil {
			t.Fatal("raw SAN replaced authorized identities")
		}
	}
}
