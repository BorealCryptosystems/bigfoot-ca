// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func signedMTCRequest(t *testing.T, client *http.Client,
	private *jose.JSONWebKey, nonceURL, accountURL, endpoint string,
	payload []byte, accept string,
) *http.Response {
	t.Helper()
	nonceResponse, err := client.Head(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	nonceResponse.Body.Close()
	if nonceResponse.StatusCode != http.StatusOK {
		t.Fatalf("ACME nonce response: %d", nonceResponse.StatusCode)
	}
	options := new(jose.SignerOptions)
	options.WithHeader("nonce", nonceResponse.Header.Get("Replay-Nonce"))
	options.WithHeader("url", endpoint)
	if accountURL == "" {
		public := private.Public()
		options.WithHeader("jwk", public)
	} else {
		options.WithHeader("kid", accountURL)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(private.Algorithm), Key: private.Key,
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatal("ACME JWS has the wrong number of parts")
	}
	encoded, err := json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{parts[0], parts[1], parts[2]})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, endpoint,
		bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/jose+json")
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
