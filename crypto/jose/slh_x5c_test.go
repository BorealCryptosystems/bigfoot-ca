// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhTokenFixture(t *testing.T, issuerProfile, leafProfile slhdsa.Profile) (
	[]byte, []byte, *slhdsa.PrivateKey, composite.ChainOptions,
) {
	t.Helper()
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	now := time.Now().UTC()
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, issuerProfile)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SLH root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, leafProfile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "SLH leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, leafKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, leaf, leafKey, composite.ChainOptions{
		DERLimits:       limits,
		MaxCertificates: 2,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
}

func TestSelectSLHX5cTokenForRefusal(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	_, leaf, _, _ := slhTokenFixture(t, profile, profile)
	algorithm, err := SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name   string
		header map[string]any
		want   bool
	}{
		{"SLH algorithm", map[string]any{"alg": algorithm}, true},
		{"classical algorithm with SLH leaf", map[string]any{
			"alg":         "EdDSA",
			"x5cInsecure": []string{base64.StdEncoding.EncodeToString(leaf)},
		}, true},
		{"classical algorithm", map[string]any{"alg": "EdDSA"}, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			encoded, err := json.Marshal(item.header)
			if err != nil {
				t.Fatal(err)
			}
			compact := base64.RawURLEncoding.EncodeToString(encoded) + ".e30.signature"
			if got := SelectSLHX5cToken(compact, int64(len(compact))); got != item.want {
				t.Fatalf("SLH legacy selector = %v, want %v", got, item.want)
			}
			if SelectSLHX5cToken(compact, 2) {
				t.Fatal("oversized protected header was selected")
			}
		})
	}
	if SelectSLHX5cToken("invalid.e30.signature", 1024) {
		t.Fatal("malformed protected header was selected")
	}
}
