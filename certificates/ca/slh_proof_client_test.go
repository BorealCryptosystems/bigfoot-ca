// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"
)

func TestRenewWithSLHProofV1RejectsInvalidClientInput(t *testing.T) {
	validURL, err := url.Parse("https://ca.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		endpoint: validURL,
		client: &uaClient{Client: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}}},
	}
	for _, item := range []struct {
		name         string
		ctx          context.Context
		body         []byte
		requestLimit int64
		limit        int64
	}{
		{"nil context", nil, []byte(`{}`), 100, 100},
		{"empty body", context.Background(), nil, 100, 100},
		{"oversized request", context.Background(), []byte(`{}`), 1, 100},
		{"zero response limit", context.Background(), []byte(`{}`), 100, 0},
		{"sentinel overflow", context.Background(), []byte(`{}`), 100, int64(^uint64(0) >> 1)},
	} {
		t.Run(item.name, func(t *testing.T) {
			if _, err := client.RenewWithSLHProofV1(item.ctx, item.body,
				item.requestLimit, item.limit); err == nil {
				t.Fatal("invalid SLH-DSA client input accepted")
			}
		})
	}
	httpURL, err := url.Parse("http://ca.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	client.endpoint = httpURL
	if _, err := client.RenewWithSLHProofV1(context.Background(),
		[]byte(`{}`), 100, 100); err == nil {
		t.Fatal("plaintext SLH-DSA endpoint accepted")
	}
}
