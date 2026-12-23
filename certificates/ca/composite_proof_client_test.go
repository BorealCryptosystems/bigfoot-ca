// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestCompositeRequestBodyTransport(t *testing.T) {
	input := map[string]any{"csr": "request"}
	for _, size := range []int{maxCompositeHeaderProofBytes, maxCompositeHeaderProofBytes + 1} {
		proof := strings.Repeat("x", size)
		encoded, bodyProof, err := compositeRequestBody(proof, input)
		if err != nil || bodyProof != (size > maxCompositeHeaderProofBytes) {
			t.Fatalf("transport selection at %d bytes: body=%v, err=%v", size, bodyProof, err)
		}
		var decoded map[string]string
		if err := json.Unmarshal(encoded, &decoded); err != nil || decoded["csr"] != "request" {
			t.Fatalf("request body changed at %d bytes: %v", size, err)
		}
		if bodyProof && decoded["token"] != proof || !bodyProof && decoded["token"] != "" {
			t.Fatalf("proof location at %d bytes is incorrect", size)
		}
		if _, exists := input["token"]; exists {
			t.Fatal("input request map was mutated")
		}
	}
}

func TestProofTransportIsolation(t *testing.T) {
	config := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:       []tls.Certificate{{}},
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			t.Fatal("unexpected identity selection")
			return nil, nil
		},
	}
	base := &http.Transport{TLSClientConfig: config}
	client, err := NewClient("https://ca.example.invalid", WithNoDefaultIdentity(), WithTransport(base))
	if err != nil {
		t.Fatal(err)
	}
	isolated, err := client.isolatedProofClient("composite")
	if err != nil {
		t.Fatal(err)
	}
	defer isolated.CloseIdleConnections()
	current := isolated.Transport.(*http.Transport).TLSClientConfig
	if current == config || len(current.Certificates) != 0 || current.GetClientCertificate != nil ||
		current.ClientSessionCache != nil || current.MinVersion != tls.VersionTLS13 ||
		len(current.CurvePreferences) != 1 || current.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatal("proof transport leaked an identity or changed TLS policy")
	}
	if len(config.Certificates) != 1 || config.GetClientCertificate == nil || config.ClientSessionCache == nil ||
		isolated.CheckRedirect == nil || isolated.CheckRedirect(nil, nil) == nil {
		t.Fatal("original transport changed or redirection accepted")
	}
}

func TestCompositeProofRefusesInvalidInput(t *testing.T) {
	for _, origin := range []string{"https://ca.example.invalid", "http://ca.example.invalid"} {
		client, err := NewClient(origin, WithNoDefaultIdentity(), WithTransport(http.DefaultTransport))
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range []struct {
			proof string
			limit int64
		}{
			{"", 1024}, {"x\ny", 1024}, {"x", 0}, {"x", 1}, {"x", 1<<63 - 1},
		} {
			if _, err := client.RenewWithCompositeProof(t.Context(), input.proof, input.limit); err == nil {
				t.Fatal("invalid proof input accepted")
			}
		}
		if _, err := client.RekeyWithCompositeProof(t.Context(), "proof", []byte("malformed"), 100); err == nil {
			t.Fatal("malformed composite replacement accepted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := client.RenewWithCompositeProof(ctx, "proof", 1024); err == nil {
			t.Fatal("unusable or plaintext transport accepted")
		}
	}
}
