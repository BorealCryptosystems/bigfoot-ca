// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func checkCompositeJSONLimit(t *testing.T, profile composite.Profile, cfg *config.Config, client *http.Client, serverURL, path, csr string) {
	t.Helper()
	if profile != composite.MLDSA44Ed25519 {
		return
	}
	body, err := json.Marshal(map[string]string{
		"csr": csr, "ott": "invalid-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []int{0, 1} {
		length := int(cfg.MaxCompositeRequestBytes()) + extra
		request, err := http.NewRequest(http.MethodPost, serverURL+path,
			io.MultiReader(bytes.NewReader(body),
				io.LimitReader(compositeHTTPSpaces{}, int64(length-len(body)))))
		if err != nil {
			t.Fatal(err)
		}
		request.ContentLength = int64(length)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer invalid-token")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		want := http.StatusUnauthorized
		if extra != 0 {
			want = http.StatusBadRequest
		}
		if response.StatusCode != want {
			t.Fatalf("%s JSON size %d status %d, want %d",
				path, length, response.StatusCode, want)
		}
	}
	request, err := http.NewRequest(http.MethodPost, serverURL+path,
		strings.NewReader(string(body)+`{}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer invalid-token")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("%s accepted a second JSON object: %d", path, response.StatusCode)
	}
}
