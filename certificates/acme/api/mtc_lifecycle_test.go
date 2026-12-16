// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestParseMTCLifecycleAndCanonicalRequest(t *testing.T) {
	previous := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	csr := []byte{0x30, 0x02, 0x05, 0x00}
	for _, operation := range []string{"renew", "rekey"} {
		t.Run(operation, func(t *testing.T) {
			encoded, err := json.Marshal(map[string]any{
				"version":             1,
				"operation":           operation,
				"previousCertificate": base64.RawURLEncoding.EncodeToString(previous),
				"proof":               "header.payload.signature",
			})
			if err != nil {
				t.Fatal(err)
			}
			request, err := parseMTCLifecycle(encoded, 16<<10)
			if err != nil || request.Operation != operation ||
				!bytes.Equal(request.PreviousCertificate, previous) {
				t.Fatalf("valid extension refused: %v", err)
			}
			canonical, err := mtcLifecycleCanonicalRequest(csr, request)
			if err != nil {
				t.Fatal(err)
			}
			want := `{"csr":"MAIFAA","previousCertificate":"MAMCAQE","operation":"` +
				operation + `"}`
			if string(canonical) != want {
				t.Fatalf("canonical request = %s, want %s", canonical, want)
			}
		})
	}
}

func TestParseMTCFinalizePayloadRejectsAmbiguity(t *testing.T) {
	for _, input := range []string{
		`{"csr":"AQ","mtcLifecycle":{"version":1}}`,
		`{"csr":"AQ"}`,
	} {
		if _, err := parseMTCFinalizePayload([]byte(input)); err != nil {
			t.Fatalf("valid MTC finalize payload refused: %v", err)
		}
	}
	for _, input := range []string{
		`null`,
		`{"csr":"AQ","csr":"Ag"}`,
		`{"csr":"AQ","mtcLifecycle":null}`,
		`{"csr":"AQ","unknown":true}`,
		`{"csr":null}`,
		`{"csr":"AQ"} {}`,
	} {
		if _, err := parseMTCFinalizePayload([]byte(input)); err == nil {
			t.Fatalf("ambiguous MTC finalize payload accepted: %s", input)
		}
	}
}

func TestParseMTCLifecycleRefusesAmbiguousAndOversizedInput(t *testing.T) {
	base := `{"version":1,"operation":"renew","previousCertificate":"MAMCAQE","proof":"a.b.c"}`
	for _, input := range []string{
		`null`,
		`{"version":1,"version":1,"operation":"renew","previousCertificate":"MAMCAQE","proof":"a.b.c"}`,
		`{"version":1,"operation":"renew","previousCertificate":"MAMCAQE","proof":"a.b.c","unknown":1}`,
		`{"version":2,"operation":"renew","previousCertificate":"MAMCAQE","proof":"a.b.c"}`,
		`{"version":1,"operation":"replace","previousCertificate":"MAMCAQE","proof":"a.b.c"}`,
		`{"version":1,"operation":"renew","previousCertificate":"MAMCAQE=","proof":"a.b.c"}`,
		`{"version":1,"operation":"renew","previousCertificate":"","proof":"a.b.c"}`,
		`{"version":1,"operation":"renew","previousCertificate":"MAMCAQE","proof":null}`,
		`{"version":1,"operation":"renew","previousCertificate":"MAMCAQE","proof":"a.b.c"} {}`,
		strings.Replace(base, `"proof":"a.b.c"`, `"proof":"`+strings.Repeat("x", 17)+`"`, 1),
	} {
		if _, err := parseMTCLifecycle([]byte(input), 16); err == nil {
			t.Fatalf("invalid lifecycle accepted: %s", input)
		}
	}
	tooLarge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1},
		certificate.DefaultLimits().MaxCertificateBytes+1))
	encoded := strings.Replace(base, "MAMCAQE", tooLarge, 1)
	if _, err := parseMTCLifecycle([]byte(encoded), 16<<10); err == nil {
		t.Fatal("oversized certificate accepted")
	}
	if _, err := parseMTCLifecycle([]byte(base), math.MaxInt); err == nil {
		t.Fatal("overflowing proof limit accepted")
	}
	if _, err := mtcLifecycleCanonicalRequest(nil, mtcLifecycleRequest{
		Operation: "renew", PreviousCertificate: []byte{1},
	}); err == nil {
		t.Fatal("empty CSR accepted for canonical request")
	}
}
