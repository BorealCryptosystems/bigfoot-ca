// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHCSRRequestProbeRestoresClassicalBodyAndBoundsSelection(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "subject.example.invalid"},
	}, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	classicalPublic, classicalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "classic"}}, classicalKey)
	if err != nil || len(classicalPublic) == 0 {
		t.Fatal("classical CSR fixture failed")
	}
	marshal := func(csr []byte, extra string) []byte {
		t.Helper()
		encoded, err := json.Marshal(map[string]any{
			"csr": string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: csr,
			})),
			"extra": extra,
		})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	probe := func(body []byte, limit int64, selected bool) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, "https://example.invalid/sign",
			bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if got := slhCSRRequestProbe(request, limit); got != selected {
			t.Fatalf("SLH routing selected=%v, want %v", got, selected)
		}
		restored, readErr := io.ReadAll(request.Body)
		closeErr := request.Body.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(restored, body) {
			t.Fatalf("request body changed: read=%v close=%v", readErr, closeErr)
		}
	}
	slhBody := marshal(csrDER, "")
	probe(slhBody, int64(len(slhBody)), true)
	probe(slhBody, int64(len(slhBody)-1), false)
	probe(marshal(classicalCSR, strings.Repeat("x", len(slhBody))),
		int64(len(slhBody)), false)
	lateCSR, err := json.Marshal(struct {
		Pad string `json:"pad"`
		CSR string `json:"csr"`
	}{
		Pad: strings.Repeat("x", len(slhBody)),
		CSR: string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csrDER,
		})),
	})
	if err != nil {
		t.Fatal(err)
	}
	probe(lateCSR, int64(len(slhBody)), false)
	probe(slhBody, math.MaxInt64, true)
}

func TestSLHLifecycleProbeSelectsOversizeAndBadX5CWithoutFallback(t *testing.T) {
	protected, err := json.Marshal(map[string]any{
		"alg": "SLH-DSA-SHA2-128s", "x5cInsecure": []string{"bad certificate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(protected) + ".e30.AA"
	if !slhLifecycleTokenProbe(token, int64(len(token)-1)) {
		t.Fatal("oversized SLH alg was sent to the classical route")
	}
	request, err := http.NewRequest(http.MethodPost,
		"https://example.invalid/renew", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if !slhLifecycleRequestProbe(request, int64(len(token)-1)) {
		t.Fatal("SLH bearer with bad x5c was not selected")
	}
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, []byte(" ")...)
	limit := int64(len(body) - 1)
	request, err = http.NewRequest(http.MethodPost,
		"https://example.invalid/renew", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if slhLifecycleRequestProbe(request, limit) {
		t.Fatal("anonymous SLH body bypassed the inherited missing-peer refusal")
	}
	remaining, err := io.ReadAll(request.Body)
	if err != nil || !bytes.Equal(remaining, body) {
		t.Fatal("anonymous legacy body was read during route selection")
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	request, err = http.NewRequest(http.MethodPost,
		"https://example.invalid/renew", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{}},
	}
	if slhLifecycleRequestProbe(request, limit) {
		t.Fatal("SLH bearer displaced the inherited TLS peer priority")
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	request, err = http.NewRequest(http.MethodPost,
		"https://example.invalid/renew", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if slhLifecycleRequestProbe(request, math.MaxInt64) {
		t.Fatal("anonymous body was selected under maximum configured limit")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if !slhLifecycleRequestProbe(request, math.MaxInt64) {
		t.Fatal("maximum configured limit overflows routing")
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	// Use a valid, recognizable JOSE header on both sides of the boundary.
	// Raw base64url has no encoding with a length of 1 mod 4, so the first
	// valid length above 1 MiB is 1 MiB + 2 bytes.
	baseHeader := []byte(`{"alg":"SLH-DSA-SHA2-128s"}`)
	paddedToken := func(decodedBytes int) string {
		t.Helper()
		padding := bytes.Repeat([]byte{' '}, decodedBytes-len(baseHeader))
		protected := append(append([]byte(nil), baseHeader...), padding...)
		return base64.RawURLEncoding.EncodeToString(protected) + ".e30.AA"
	}
	atLimit := paddedToken(http.DefaultMaxHeaderBytes * 3 / 4)
	if len(strings.SplitN(atLimit, ".", 2)[0]) != http.DefaultMaxHeaderBytes ||
		!slhLifecycleTokenProbe(atLimit, math.MaxInt64) {
		t.Fatal("valid obsolete bearer at the HTTP limit was not recognized")
	}
	aboveLimit := paddedToken(http.DefaultMaxHeaderBytes*3/4 + 1)
	if len(strings.SplitN(aboveLimit, ".", 2)[0]) != http.DefaultMaxHeaderBytes+2 {
		t.Fatal("oversized JOSE fixture does not cross the HTTP limit")
	}
	if slhLifecycleTokenProbe(aboveLimit, math.MaxInt64) {
		t.Fatal("obsolete bearer header above the HTTP limit was decoded")
	}
}
