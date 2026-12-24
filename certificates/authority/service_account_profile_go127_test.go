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
	clone := *p
	opts[0] = &clone
	if refused, err := a.SignWithContext(t.Context(), csr, request, opts...); err == nil || len(refused) != 0 {
		t.Fatal("unregistered service account accepted")
	}
}
