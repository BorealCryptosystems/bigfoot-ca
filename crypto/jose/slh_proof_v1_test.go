// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func proofV1Fixture(t *testing.T, profile slhdsa.Profile) (string, []byte, *slhdsa.PublicKey) {
	t.Helper()
	_, leafDER, private, options := slhTokenFixture(t, profile, profile)
	compact, err := SignSLHProofV1([]byte(`{"version":1}`), leafDER,
		private, options.DERLimits, 1<<20, 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	return compact, leafDER, private.PublicKey()
}

func TestSignSLHProofV1RejectsMismatchedKeyAndLimits(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	_, leafDER, private, options := slhTokenFixture(t, profile, profile)
	_, _, otherPrivate, _ := slhTokenFixture(t, profile, profile)
	if _, err := SignSLHProofV1([]byte(`{"version":1}`), leafDER,
		otherPrivate, options.DERLimits, 1<<20, 16<<10); err == nil {
		t.Fatal("different signer accepted")
	}
	if _, err := SignSLHProofV1([]byte(`{"version":1}`), leafDER,
		private, options.DERLimits, 1, 16<<10); err == nil {
		t.Fatal("undersized token limit accepted")
	}
	if _, err := SignSLHProofV1([]byte(`{"version":1}`), leafDER,
		private, options.DERLimits, 1<<20, 1); err == nil {
		t.Fatal("undersized protected header limit accepted")
	}
}

func TestSignSLHProofV1WithClassicalSubjectUnderSLHIssuer(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	issuer, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	_, subjectKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Ed subject"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, subjectKey.Public(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuer,
		[][]byte{leaf}, composite.ChainOptions{
			Time: now, Purpose: x509.ExtKeyUsageClientAuth, DERLimits: limits,
			MaxCertificates: 2, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}); err != nil {
		t.Fatalf("mixed issuer path is invalid: %v", err)
	}
	compact, err := SignSLHProofV1([]byte(`{"version":1}`), leaf,
		subjectKey, limits, 1<<20, 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	header, err := ParseSLHProofV1Header(compact, int64(len(compact)), 16<<10)
	if err != nil || header.Algorithm != EdDSA {
		t.Fatalf("subject algorithm was not EdDSA: %v", err)
	}
	parsed, err := composite.ParseSLHCertificate(leaf, limits)
	if err != nil {
		t.Fatal(err)
	}
	public, err := parsed.SubjectPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySLHProofV1(compact, leaf, public,
		int64(len(compact)), 16<<10); err != nil {
		t.Fatalf("mixed subject proof refused: %v", err)
	}
	otherAlgorithm, err := SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint := sha256.Sum256(leaf)
	altered := replaceProofHeader(t, compact, fmt.Sprintf(
		`{"alg":%q,"typ":%q,"x5t#S256":%q}`,
		otherAlgorithm, SLHProofV1Type,
		base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	))
	if _, err := VerifySLHProofV1(altered, leaf, public,
		int64(len(altered)), 16<<10); err == nil {
		t.Fatal("SLH algorithm accepted for classical subject")
	}
}

func replaceProofHeader(t *testing.T, compact, jsonHeader string) string {
	t.Helper()
	_, remainder, ok := strings.Cut(compact, ".")
	if !ok {
		t.Fatal("invalid fixture compact JWS")
	}
	return base64.RawURLEncoding.EncodeToString([]byte(jsonHeader)) + "." + remainder
}

func TestSLHProofV1HeaderAndSignature(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			compact, leafDER, key := proofV1Fixture(t, profile)
			header, err := ParseSLHProofV1Header(compact,
				int64(len(compact)), 16<<10)
			if err != nil || header.Algorithm == "" {
				t.Fatalf("valid protected header refused: %v", err)
			}
			subject, err := SLHProofV1Subject(leafDER)
			if err != nil || subject != base64.RawURLEncoding.EncodeToString(header.Thumbprint[:]) {
				t.Fatalf("leaf subject does not match header thumbprint: %v", err)
			}
			payload, err := VerifySLHProofV1(compact, leafDER, key,
				int64(len(compact)), 16<<10)
			if err != nil || !bytes.Equal(payload, []byte(`{"version":1}`)) {
				t.Fatalf("valid proof refused or changed: %v", err)
			}
			if _, err := VerifySLHProofV1(compact, []byte("other DER"), key,
				int64(len(compact)), 16<<10); err == nil {
				t.Fatal("different exact DER accepted")
			}
			if _, err := VerifySLHProofV1(compact, leafDER, key,
				int64(len(compact)-1), 16<<10); err == nil {
				t.Fatal("token over exact limit accepted")
			}
		})
	}
}

func TestSLHProofV1RejectsHeaderAmbiguityAndTampering(t *testing.T) {
	if _, err := SLHProofV1Subject(nil); err == nil {
		t.Fatal("absent certificate has a subject")
	}
	profile := slhdsa.Profiles()[0]
	compact, leafDER, key := proofV1Fixture(t, profile)
	_, _, otherKey := proofV1Fixture(t, profile)
	algorithm, err := SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(leafDER)
	thumbprint := base64.RawURLEncoding.EncodeToString(digest[:])
	valid := fmt.Sprintf(`{"alg":%q,"typ":%q,"x5t#S256":%q}`,
		algorithm, SLHProofV1Type, thumbprint)
	for _, test := range []struct {
		name   string
		header string
	}{
		{"duplicate alg", strings.TrimSuffix(valid, "}") + `,"alg":"other"}`},
		{"escaped duplicate alg", strings.TrimSuffix(valid, "}") + `,"\u0061lg":"other"}`},
		{"x5c legacy field", strings.TrimSuffix(valid, "}") + `,"x5cInsecure":[]}`},
		{"unknown field", strings.TrimSuffix(valid, "}") + `,"kid":"other"}`},
		{"wrong type", strings.Replace(valid, SLHProofV1Type, "other", 1)},
		{"absent thumbprint", fmt.Sprintf(`{"alg":%q,"typ":%q}`,
			algorithm, SLHProofV1Type)},
		{"invalid thumbprint", strings.Replace(valid, thumbprint, "AA", 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := replaceProofHeader(t, compact, test.header)
			if _, err := ParseSLHProofV1Header(altered,
				int64(len(altered)), 16<<10); err == nil {
				t.Fatal("invalid protected header accepted")
			}
		})
	}
	if _, err := VerifySLHProofV1(compact+"A", leafDER, key,
		int64(len(compact)+1), 16<<10); err == nil {
		t.Fatal("altered signature accepted")
	}
	if _, err := VerifySLHProofV1(compact, leafDER, otherKey,
		int64(len(compact)), 16<<10); err == nil {
		t.Fatal("different subject key accepted")
	}
	first, _, _ := strings.Cut(compact, ".")
	if _, err := ParseSLHProofV1Header(compact,
		int64(len(compact)), int64(len(first)-1)); err == nil {
		t.Fatal("protected header over its limit accepted")
	}
	otherAlgorithm, err := SLHSignatureAlgorithm(slhdsa.Profiles()[1])
	if err != nil {
		t.Fatal(err)
	}
	otherProfile := replaceProofHeader(t, compact,
		strings.Replace(valid, string(algorithm), string(otherAlgorithm), 1))
	if _, err := VerifySLHProofV1(otherProfile, leafDER, key,
		int64(len(otherProfile)), 16<<10); err == nil {
		t.Fatal("algorithm of a different profile accepted")
	}
}
