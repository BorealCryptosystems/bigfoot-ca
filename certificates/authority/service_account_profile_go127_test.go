// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package authority

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// Use the service account's offline public-key verifier, the real CSR and
// the same software CA used for the native issuer tests.
func testMLDSAServiceAccount(t *testing.T, a *Authority, csr *x509.CertificateRequest, intermediate *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	p := &provisioner.K8sSA{
		Type: "K8sSA", Name: "service-account",
		PubKeys: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
	}
	cfg, err := a.generateProvisionerConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Init(cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.provisioners.Store(p); err != nil {
		t.Fatal(err)
	}
	token := func(private *ecdsa.PrivateKey) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: private}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jose.Signed(signer).Claims(map[string]any{
			"iss": "kubernetes/serviceaccount",
			"sub": "system:serviceaccount:test:identity",
			"kubernetes.io/serviceaccount/service-account.name": "identity",
			"exp": time.Now().Add(2 * time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if opts, err := p.AuthorizeSign(t.Context(), token(other)); err == nil || len(opts) != 0 {
		t.Fatal("foreign service account key accepted")
	}
	opts, err := p.AuthorizeSign(t.Context(), token(key))
	if err != nil {
		t.Fatal("valid service account was refused")
	}
	request := provisioner.SignOptions{NotAfter: provisioner.NewTimeDuration(time.Now().Add(30 * time.Minute))}
	chain, err := a.SignWithContext(t.Context(), csr, request, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) || chain[0].CheckSignatureFrom(intermediate) != nil {
		t.Fatal("invalid service account chain")
	}
	// An explicit selection must change the subject without changing the
	// issuer, including when its own profile is excluded.
	ecDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: csr.Subject, DNSNames: csr.DNSNames}, other)
	if err != nil {
		t.Fatal(err)
	}
	ecCSR, err := x509.ParseCertificateRequest(ecDER)
	if err != nil {
		t.Fatal(err)
	}
	if issued, err := a.SignWithContext(t.Context(), ecCSR, request, opts...); err == nil || len(issued) != 0 {
		t.Fatal("default native profile unexpectedly widened")
	}
	activate := func(profile string) []provisioner.SignOption {
		t.Helper()
		next := &provisioner.K8sSA{
			Type: p.Type, Name: p.Name, PubKeys: p.PubKeys,
			SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{profile}, AllowedOperations: []string{"issue"}},
		}
		if err := next.Init(cfg); err != nil {
			t.Fatal(err)
		}
		if err := a.provisioners.Update(next); err != nil {
			t.Fatal(err)
		}
		fresh, err := next.AuthorizeSign(t.Context(), token(key))
		if err != nil {
			t.Fatal(err)
		}
		return fresh
	}
	allowed := activate("ECDSA")
	issued, err := a.SignWithContext(t.Context(), ecCSR, request, allowed...)
	if err != nil {
		t.Fatal(err)
	}
	if len(issued) != 2 || !bytes.Equal(issued[0].RawSubjectPublicKeyInfo, ecCSR.RawSubjectPublicKeyInfo) || !bytes.Equal(issued[1].Raw, intermediate.Raw) || issued[0].CheckSignatureFrom(intermediate) != nil {
		t.Fatal("subject selection changed the issuer or key")
	}
	if issued, err := a.SignWithContext(t.Context(), csr, request, allowed...); err == nil || len(issued) != 0 {
		t.Fatal("issuer profile was implicitly authorized")
	}
	restricted := activate("Ed25519")
	for _, options := range [][]provisioner.SignOption{allowed, restricted} {
		if issued, err := a.SignWithContext(t.Context(), ecCSR, request, options...); err == nil || len(issued) != 0 {
			t.Fatal("stale or restricted authorization accepted")
		}
	}
	clone := *p
	opts[0] = &clone
	if refused, err := a.SignWithContext(t.Context(), csr, request, opts...); err == nil || len(refused) != 0 {
		t.Fatal("unregistered service account accepted")
	}
}
