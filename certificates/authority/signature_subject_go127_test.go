//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func testMLDSAAllowedSubjects(t *testing.T, a *Authority, issuer string, validity provisioner.CertificateModifierFunc,
	intermediate *x509.Certificate) {
	t.Helper()
	generate := map[string]func() (crypto.Signer, error){
		"RSA":       func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) },
		"ECDSA":     func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
		"Ed25519":   func() (crypto.Signer, error) { _, key, err := ed25519.GenerateKey(rand.Reader); return key, err },
		"ML-DSA-44": func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA44()) },
		"ML-DSA-65": func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) },
		"ML-DSA-87": func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) },
	}
	for _, name := range []string{"RSA", "ECDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run("explicit-"+name, func(t *testing.T) {
			key, err := generate[name]()
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509util.CreateCertificateRequest("example.test", []string{"example.test"}, key)
			if err != nil {
				t.Fatal(err)
			}
			policy := &provisioner.SignaturePolicy{AllowedProfiles: []string{name}}
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			prov := &provisioner.JWK{ID: "explicit-" + name, Name: "explicit-" + name, SignaturePolicy: policy,
				Key: &jose.JSONWebKey{Key: pub, KeyID: name, Use: "sig", Algorithm: string(jose.EdDSA)}}
			if err := a.provisioners.Store(prov); err != nil {
				t.Fatal(err)
			}
			sign := func(opts ...provisioner.SignOption) ([]*x509.Certificate, error) {
				return a.SignWithContext(t.Context(), csr, provisioner.SignOptions{}, append([]provisioner.SignOption{prov, validity}, opts...)...)
			}
			chain, err := sign()
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) != 2 || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
				chain[0].SignatureAlgorithm.String() != issuer || chain[0].CheckSignatureFrom(intermediate) != nil {
				t.Fatal("incorrect subject or issuer")
			}
			changed := provisioner.CertificateModifierFunc(func(cert *x509.Certificate, _ provisioner.SignOptions) error {
				cert.PublicKey = intermediate.PublicKey
				return nil
			})
			if forbidden, err := sign(changed); err == nil || len(forbidden) != 0 {
				t.Fatal("template replaced verified key")
			}
			stale := *prov
			if forbidden, err := a.SignWithContext(t.Context(), csr, provisioner.SignOptions{}, &stale, validity); err == nil || len(forbidden) != 0 {
				t.Fatal("unregistered copy of a provisioner signed")
			}
			excluded := "RSA"
			if name == excluded {
				excluded = "ECDSA"
			}
			policy.AllowedProfiles = []string{excluded}
			if forbidden, err := sign(); err == nil || len(forbidden) != 0 {
				t.Fatal("unauthorized subject was signed")
			}
		})
	}
}

// Register the credential on the tested CA. A bare JWK value is not an
// authenticated provisioner and cannot authorize an issuance.
func registerSigningJWK(t *testing.T, a *Authority) *provisioner.JWK {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := &provisioner.JWK{
		ID: "test-jwk", Name: "test-jwk",
		Key: &jose.JSONWebKey{Key: pub, KeyID: "test-jwk", Use: "sig", Algorithm: string(jose.EdDSA)},
	}
	if err := a.provisioners.Store(jwk); err != nil {
		t.Fatal(err)
	}
	return jwk
}
