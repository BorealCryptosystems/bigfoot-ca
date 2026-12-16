// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testSLHProofV1Claims(t *testing.T, request []byte) SLHProofV1Claims {
	t.Helper()
	identifier := make([]byte, 16)
	if _, err := rand.Read(identifier); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(request)
	return SLHProofV1Claims{
		Version:       1,
		Issuer:        "provisioner",
		Subject:       "leaf",
		Audience:      "authority",
		IssuedAt:      time.Now().Unix(),
		Expiry:        time.Now().Add(time.Minute).Unix(),
		ID:            base64.RawURLEncoding.EncodeToString(identifier),
		Operation:     "rekey",
		Method:        "POST",
		Route:         "x509.rekey",
		Parameters:    map[string]string{"serial": ""},
		RequestSHA256: base64.RawURLEncoding.EncodeToString(digest[:]),
	}
}

func TestSLHProofV1ClaimsBindExactRequestAndRoute(t *testing.T) {
	request := []byte(`{"csr":"one"}`)
	claims := testSLHProofV1Claims(t, request)
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSLHProofV1Claims(encoded)
	if err != nil || parsed.CheckRequest(request, "rekey", "POST", "x509.rekey",
		map[string]string{"serial": ""}) != nil {
		t.Fatalf("valid bound claims refused: %v", err)
	}
	for _, test := range []struct {
		name      string
		request   []byte
		operation string
		method    string
		route     string
		params    map[string]string
	}{
		{"request bytes", []byte(`{ "csr":"one" }`), "rekey", "POST", "x509.rekey", map[string]string{"serial": ""}},
		{"operation", request, "renew", "POST", "x509.rekey", map[string]string{"serial": ""}},
		{"method", request, "rekey", "GET", "x509.rekey", map[string]string{"serial": ""}},
		{"route", request, "rekey", "POST", "x509.renew", map[string]string{"serial": ""}},
		{"parameter value", request, "rekey", "POST", "x509.rekey", map[string]string{"serial": "other"}},
		{"parameter key with empty value", request, "rekey", "POST", "x509.rekey", map[string]string{"other": ""}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if parsed.CheckRequest(test.request, test.operation, test.method,
				test.route, test.params) == nil {
				t.Fatal("unbound request accepted")
			}
		})
	}
}

func TestSLHProofV1ClaimsRejectAmbiguity(t *testing.T) {
	claims := testSLHProofV1Claims(t, []byte(`{}`))
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	valid := string(encoded)
	for _, test := range []struct {
		name    string
		payload string
	}{
		{"duplicate top-level", strings.TrimSuffix(valid, "}") + `,"aud":"other"}`},
		{"escaped duplicate top-level", strings.TrimSuffix(valid, "}") + `,"\u0061ud":"other"}`},
		{"unknown top-level", strings.TrimSuffix(valid, "}") + `,"role":"admin"}`},
		{"duplicate nested", strings.Replace(valid,
			`"parameters":{"serial":""}`, `"parameters":{"serial":"","serial":""}`, 1)},
		{"null subject", strings.Replace(valid, `"sub":"leaf"`, `"sub":null`, 1)},
		{"short jti", strings.Replace(valid, `"jti":"`+claims.ID+`"`, `"jti":"AA"`, 1)},
		{"extra object", valid + `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.payload == valid {
				t.Fatal("negative fixture unchanged")
			}
			if _, err := ParseSLHProofV1Claims([]byte(test.payload)); err == nil {
				t.Fatal("ambiguous claims accepted")
			}
		})
	}
}

func TestSLHProofV1ClaimsIdentityAudienceAndTime(t *testing.T) {
	claims := testSLHProofV1Claims(t, []byte(`{}`))
	now := time.Unix(2_000_000_000, 0).UTC()
	claims.IssuedAt = now.Unix()
	claims.Expiry = now.Add(120 * time.Second).Unix()
	check := func(value SLHProofV1Claims, audience string,
		at time.Time, lifetime, skew time.Duration,
	) error {
		return value.CheckIdentityAndTime("provisioner", "leaf", audience,
			at, lifetime, skew)
	}
	if err := check(claims, "authority", now, 120*time.Second, 0); err != nil {
		t.Fatalf("valid identity and clock refused: %v", err)
	}
	for _, test := range []struct {
		name     string
		claims   SLHProofV1Claims
		audience string
		at       time.Time
		lifetime time.Duration
		skew     time.Duration
	}{
		{"other authority", claims, "other-authority", now, 120 * time.Second, 0},
		{"exact expiry", claims, "authority", now.Add(120 * time.Second), 120 * time.Second, 0},
		{"expired", claims, "authority", now.Add(121 * time.Second), 120 * time.Second, 0},
		{"longer than policy", claims, "authority", now, 119 * time.Second, 0},
		{"not issued yet", claims, "authority", now.Add(-time.Second), 120 * time.Second, 0},
		{"invalid skew", claims, "authority", now, 120 * time.Second, -time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := check(test.claims, test.audience,
				test.at, test.lifetime, test.skew); err == nil {
				t.Fatal("invalid proof context accepted")
			}
		})
	}
	if err := check(claims, "authority", now.Add(-time.Second),
		120*time.Second, time.Second); err != nil {
		t.Fatalf("configured clock skew refused: %v", err)
	}
}
