// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

type ariRoundTrip func(*http.Request) (*http.Response, error)

func (f ariRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestRenewalInfoURLChecksDirectoryOrigin(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resource string
		wantErr  bool
	}{
		{name: "same origin", resource: "https://ca.example:8443/acme/p/renewal-info"},
		{name: "different origin", resource: "https://other.example:8443/acme/p/renewal-info", wantErr: true},
		{name: "different path", resource: "https://ca.example:8443/admin/renewal-info", wantErr: true},
		{name: "query", resource: "https://ca.example:8443/acme/p/renewal-info?x=1", wantErr: true},
		{name: "downgrade", resource: "http://ca.example:8443/acme/p/renewal-info", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renewalInfoURL("https://ca.example:8443/acme/p/directory", tc.resource, "AQ.AQ")
			if (err != nil) != tc.wantErr {
				t.Fatalf("renewalInfoURL() = %q, %v; wantErr %t", got, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.resource+"/AQ.AQ" {
				t.Fatalf("URL = %q", got)
			}
		})
	}
}

func TestACMEClientGetRenewalInfo(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(time.Hour).Format(time.RFC3339)
	end := now.Add(2 * time.Hour).Format(time.RFC3339)
	validBody := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start, end)
	cert := &x509.Certificate{
		AuthorityKeyId: []byte{1}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}
	for _, tc := range []struct {
		name        string
		body        string
		retryAfter  string
		contentType string
		wantErr     bool
	}{
		{name: "valid", body: validBody, retryAfter: "21600"},
		{name: "inverted window", body: fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, end, start), retryAfter: "21600", wantErr: true},
		{name: "missing start", body: fmt.Sprintf(`{"suggestedWindow":{"end":%q}}`, end), retryAfter: "21600", wantErr: true},
		{name: "outside certificate validity", body: fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start, now.Add(25*time.Hour).Format(time.RFC3339)), retryAfter: "21600", wantErr: true},
		{name: "missing retry", body: validBody, wantErr: true},
		{name: "overflow retry", body: validBody, retryAfter: "9223372036854775", wantErr: true},
		{name: "oversize", body: strings.Repeat("x", 4097), retryAfter: "21600", wantErr: true},
		{name: "wrong content type", body: validBody, retryAfter: "21600", contentType: "text/html", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contentType := tc.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			client := &ACMEClient{
				dirLoc: "https://ca.example/acme/p/directory",
				dir: &acmeAPI.Directory{
					RenewalInfo: "https://ca.example/acme/p/renewal-info",
				},
				client: &http.Client{Transport: ariRoundTrip(func(request *http.Request) (*http.Response, error) {
					if request.Method != http.MethodGet ||
						request.URL.String() != "https://ca.example/acme/p/renewal-info/AQ.AQ" {
						t.Fatalf("unexpected ARI request %s %s", request.Method, request.URL)
					}
					return &http.Response{StatusCode: http.StatusOK,
						Header: http.Header{
							"Retry-After":  {tc.retryAfter},
							"Content-Type": {contentType},
						},
						Body:    io.NopCloser(strings.NewReader(tc.body)),
						Request: request}, nil
				})},
			}
			info, err := client.GetRenewalInfo(t.Context(), cert)
			if (err != nil) != tc.wantErr {
				t.Fatalf("GetRenewalInfo() = %+v, %v; wantErr %t", info, err, tc.wantErr)
			}
			if !tc.wantErr && info.RetryAfter != 6*time.Hour {
				t.Fatalf("RetryAfter = %s", info.RetryAfter)
			}
		})
	}
}
