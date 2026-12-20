// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhProofV1ClientFixture(t *testing.T, profile slhdsa.Profile,
	classicalSubject bool,
) SLHProofV1ClientInput {
	t.Helper()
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
	var signer crypto.Signer
	if classicalSubject {
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	} else {
		signer, err = slhdsa.GenerateKey(rand.Reader, profile)
	}
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SLH leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, signer.Public(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	return SLHProofV1ClientInput{
		AuthenticationLeafDER: leaf, PresentedDER: [][]byte{leaf, issuer},
		Signer: signer,
		Issuer: "provisioner-1", AuthorityID: "authority-1",
		Operation: "renew", Method: http.MethodPost, Route: "x509.renew",
		Parameters: map[string]string{},
		Request:    json.RawMessage("  { \"name\" : \"<leaf>\" }  "),
		Policy:     (&config.Config{}).EffectiveSLHProofPolicy(),
		DERLimits:  limits, Now: now,
	}
}

func TestSLHProofV1ClientToParserAllProfiles(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			t.Parallel()
			input := slhProofV1ClientFixture(t, profile, false)
			t.Run("presented", func(t *testing.T) {
				verifySLHProofV1ClientToParser(t, input)
			})
			t.Run("known", func(t *testing.T) {
				input.PresentedDER = nil
				verifySLHProofV1ClientToParser(t, input)
			})
			t.Run("admin mutation algorithm", func(t *testing.T) {
				admin := input
				admin.Operation = "admin"
				admin.Method = http.MethodPost
				admin.Route = "admin:post:/admins"
				admin.Parameters = map[string]string{"query": ""}
				admin.Request = json.RawMessage(`{"subject":"<leaf>"}`)
				verifySLHProofV1ClientToParser(t, admin)
			})
		})
	}
	t.Run("classical subject under SLH issuer", func(t *testing.T) {
		input := slhProofV1ClientFixture(t, slhdsa.Profiles()[0], true)
		verifySLHProofV1ClientToParser(t, input)
		input.PresentedDER = nil
		verifySLHProofV1ClientToParser(t, input)
	})
}

func verifySLHProofV1ClientToParser(t *testing.T, input SLHProofV1ClientInput) {
	t.Helper()
	body, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(input.Method, "https://ca.example.invalid/renew",
		bytes.NewReader(body))
	request.Header.Set("Content-Type", SLHProofV1MediaType)
	selected, err := selectSLHProofV1MediaType(request, input.Policy.HeaderBytes)
	if err != nil || !selected {
		t.Fatalf("client media type not selected: %v", err)
	}
	envelope, err := readSLHProofV1Envelope(request,
		slhProofV1LimitsFromPolicy(input.Policy))
	if err != nil {
		t.Fatal(err)
	}
	if len(input.PresentedDER) == 0 {
		if len(envelope.certificate) != 0 || len(envelope.intermediates) != 0 {
			t.Fatal("known certificate was unexpectedly presented")
		}
	} else if !bytes.Equal(envelope.certificate, input.PresentedDER[0]) ||
		len(envelope.intermediates) != len(input.PresentedDER)-1 ||
		!bytes.Equal(envelope.intermediates[0], input.PresentedDER[1]) {
		t.Fatal("client certificate chain changed in transport")
	}
	leaf, err := composite.ParseSLHCertificate(input.AuthenticationLeafDER,
		input.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	public, err := leaf.SubjectPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jose.VerifySLHProofV1(envelope.proof,
		input.AuthenticationLeafDER, public, input.Policy.JWSBytes,
		input.Policy.HeaderBytes)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jose.ParseSLHProofV1Claims(payload)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := jose.SLHProofV1Subject(input.AuthenticationLeafDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := claims.CheckIdentityAndTime(input.Issuer, subject,
		input.AuthorityID, input.Now, input.Policy.Lifetime,
		input.Policy.ClockSkew); err != nil {
		t.Fatal(err)
	}
	if err := claims.CheckRequest(envelope.request, input.Operation,
		input.Method, input.Route, input.Parameters); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(envelope.request, input.Request) ||
		!bytes.Contains(envelope.request, []byte(`\u003cleaf\u003e`)) {
		t.Fatal("test did not exercise final serialized request bytes")
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSLHProofV1ClientRejectsInvalidInput(t *testing.T) {
	input := slhProofV1ClientFixture(t, slhdsa.Profiles()[0], false)
	body, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseSLHProofV1Envelope(body,
		slhProofV1LimitsFromPolicy(input.Policy))
	if err != nil {
		t.Fatal(err)
	}
	input.Policy.BodyBytes = int64(len(body))
	if _, err := BuildSLHProofV1Envelope(input); err != nil {
		t.Fatalf("body exactly at its limit refused: %v", err)
	}
	input.Policy.BodyBytes--
	if _, err := BuildSLHProofV1Envelope(input); err == nil {
		t.Fatal("body one byte over its limit accepted")
	}
	input.Policy.BodyBytes = config.DefaultSLHProofBodyBytes
	input.Policy.JWSBytes = int64(len(parsed.proof))
	if _, err := BuildSLHProofV1Envelope(input); err != nil {
		t.Fatalf("proof exactly at its limit refused: %v", err)
	}
	input.Policy.JWSBytes--
	if _, err := BuildSLHProofV1Envelope(input); err == nil {
		t.Fatal("proof one byte over its limit accepted")
	}
	input.Policy.JWSBytes = config.DefaultSLHProofJWSBytes
	for _, mutate := range []struct {
		name string
		edit func(*SLHProofV1ClientInput)
	}{
		{"authority ID", func(in *SLHProofV1ClientInput) { in.AuthorityID = "" }},
		{"provisioner ID", func(in *SLHProofV1ClientInput) { in.Issuer = "" }},
		{"presented leaf mismatch", func(in *SLHProofV1ClientInput) {
			in.PresentedDER = [][]byte{[]byte("another leaf")}
		}},
		{"duplicate request", func(in *SLHProofV1ClientInput) {
			in.Request = json.RawMessage(`{"one":1,"one":2}`)
		}},
		{"invalid JSON", func(in *SLHProofV1ClientInput) {
			in.Request = json.RawMessage(`{"one":`)
		}},
		{"body limit", func(in *SLHProofV1ClientInput) {
			in.Policy.BodyBytes = 1
		}},
		{"chain limit", func(in *SLHProofV1ClientInput) {
			in.Policy.ChainDERBytes = 1
		}},
		{"token limit", func(in *SLHProofV1ClientInput) {
			in.Policy.JWSBytes = 1
		}},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			changed := input
			mutate.edit(&changed)
			if _, err := BuildSLHProofV1Envelope(changed); err == nil {
				t.Fatal("invalid client input accepted")
			}
		})
	}
}

func TestSLHProofV1ClientOmitsKnownCertificate(t *testing.T) {
	input := slhProofV1ClientFixture(t, slhdsa.Profiles()[0], false)
	presented, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	input.PresentedDER = nil
	known, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) >= len(presented) {
		t.Fatalf("known leaf body was not smaller: first=%d known=%d",
			len(presented), len(known))
	}
	envelope, err := parseSLHProofV1Envelope(known,
		slhProofV1LimitsFromPolicy(input.Policy))
	if err != nil || len(envelope.certificate) != 0 ||
		len(envelope.intermediates) != 0 {
		t.Fatalf("known leaf unexpectedly presented a chain: %v", err)
	}
	leaf, err := composite.ParseSLHCertificate(input.AuthenticationLeafDER,
		input.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	public, err := leaf.SubjectPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jose.VerifySLHProofV1(envelope.proof,
		input.AuthenticationLeafDER, public, input.Policy.JWSBytes,
		input.Policy.HeaderBytes); err != nil {
		t.Fatalf("cached leaf proof was not verifiable: %v", err)
	}
	t.Logf("first presentation bytes=%d; known thumbprint bytes=%d",
		len(presented), len(known))
}
