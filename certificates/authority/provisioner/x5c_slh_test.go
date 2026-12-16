// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	gojose "github.com/go-jose/go-jose/v4"
)

type slhX5CTestSigner struct {
	key       *slhdsa.PrivateKey
	algorithm jose.SignatureAlgorithm
}

func (slhX5CTestSigner) Public() *gojose.JSONWebKey { return nil }
func (s slhX5CTestSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{s.algorithm}
}
func (s slhX5CTestSigner) SignPayload(payload []byte, algorithm gojose.SignatureAlgorithm) ([]byte, error) {
	if algorithm != s.algorithm {
		return nil, errors.New("wrong test algorithm")
	}
	return s.key.Sign(rand.Reader, payload, slhdsa.SigningOptions{Profile: s.key.Profile()})
}

func TestX5CRejectsLegacySLHToken(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now()
	root, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, root, leafKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	audience := "https://ca.example.invalid/1.0/sign"
	p := &X5C{Type: "X5C", Name: "test", Roots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})}
	invalidLimit := &X5C{Type: "X5C", Name: "test", Roots: p.Roots}
	if err := invalidLimit.Init(Config{SLHX5cLimitBytes: -1}); err == nil {
		t.Fatal("invalid SLH x5c limit was accepted")
	}
	defaultLimit := &X5C{Type: "X5C", Name: "test", Roots: p.Roots}
	if err := defaultLimit.Init(Config{
		Claims: globalProvisionerClaims, Audiences: testAudiences,
	}); err != nil || defaultLimit.slhTokenLimit != jose.DefaultSLHX5cTokenLimitBytes {
		t.Fatalf("direct X5C default is invalid: %v", err)
	}
	if err := p.Init(Config{
		Claims: globalProvisionerClaims, Audiences: testAudiences,
		SLHX5cLimitBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	algorithm, err := jose.SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: algorithm, Key: slhX5CTestSigner{key: leafKey, algorithm: algorithm},
	}, new(gojose.SignerOptions).WithHeader(gojose.HeaderKey(jose.X5cInsecureKey),
		[]string{base64.StdEncoding.EncodeToString(leaf), base64.StdEncoding.EncodeToString(root)}))
	if err != nil {
		t.Fatal(err)
	}
	claims := jose.Claims{
		ID: "test-x5c-slh", Issuer: "test", Subject: "leaf", Audience: []string{audience},
		IssuedAt: jose.NewNumericDate(now), NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
		Expiry: jose.NewNumericDate(now.Add(time.Minute)),
	}
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(encoded)
	if err != nil {
		t.Fatal(err)
	}
	token, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.authorizeToken(token, []string{audience}); err == nil {
		t.Fatal("legacy SLH X5C proof was authorized")
	}
	if _, err := p.GetTokenID(token); err == nil {
		t.Fatal("legacy SLH X5C token identifier was accepted")
	}
	if _, err := p.authorizeToken(token, []string{"https://other.example.invalid/sign"}); err == nil {
		t.Fatal("wrong audience was authorized")
	}
	if _, err := p.authorizeToken(token[:len(token)-1]+"A", []string{audience}); err == nil {
		t.Fatal("altered signature was authorized")
	}
}
