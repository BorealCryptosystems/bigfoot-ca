// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func TestParseMTCOrderResponse(t *testing.T) {
	certificateURL := "https://ca.example.test/acme/provisioner/certificate/mtc-id"
	body, err := json.Marshal(acme.Order{
		Status: acme.StatusValid, CertificateURL: certificateURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	newResponse := func(encoded []byte) *http.Response {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(encoded)),
			ContentLength: int64(len(encoded)),
		}
	}
	order, err := parseMTCOrderResponse(newResponse(body), int64(len(body)))
	if err != nil || order.Status != acme.StatusValid ||
		order.CertificateURL != certificateURL {
		t.Fatalf("valid bounded MTC order: %v, %v", order, err)
	}
	for _, test := range []struct {
		name   string
		body   []byte
		limit  int64
		change func(*http.Response)
	}{
		{name: "oversized", body: body, limit: int64(len(body) - 1)},
		{name: "trailing object", body: append(bytes.Clone(body), body...), limit: int64(2 * len(body))},
		{name: "missing status", body: []byte(`{"certificate":"https://ca.example.test/cert"}`), limit: int64(len(body))},
		{name: "redirect", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.StatusCode = http.StatusTemporaryRedirect }},
		{name: "compressed", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }},
		{name: "wrong content type", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.Header.Set("Content-Type", "text/plain") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := newResponse(test.body)
			if test.change != nil {
				test.change(response)
			}
			if _, err := parseMTCOrderResponse(response, test.limit); err == nil {
				t.Fatal("invalid MTC order response accepted")
			}
		})
	}
}

func TestFetchMTCOrderRejectsForeignOriginBeforeNetwork(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewAccount: "https://ca.example.test/acme/provisioner/new-account",
	}}
	if _, err := client.FetchMTCOrder(
		"https://foreign.example.test/acme/provisioner/order/1", 1024,
	); err == nil {
		t.Fatal("foreign-origin MTC order URL was accepted")
	}
}

func TestFinalizeMTCOrderRejectsForeignOriginBeforeNetwork(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewAccount: "https://ca.example.test/acme/provisioner/new-account",
	}}
	csr := &x509.CertificateRequest{Raw: []byte{0x30, 0x00}}
	if err := client.FinalizeMTCOrder(
		"https://foreign.example.test/acme/provisioner/order/1/finalize",
		csr,
	); err == nil {
		t.Fatal("foreign-origin MTC finalize URL was accepted")
	}
}

func TestParseMTCBundleResponse(t *testing.T) {
	anchorID := []byte{0x81, 0xfd, 0x59, 1}
	properties, err := transport.CertificatePropertiesPEM(anchorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(bytes.Clone(properties), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00},
	})...)
	directory := "https://ca.example.test/acme/provisioner/new-account"
	newResponse := func(body []byte) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": []string{mtcPropertiesMediaType},
				"Link": []string{
					`<https://ca.example.test/acme/provisioner/certificate/id/landmark>;rel="acme-optional-alternate"`,
				},
			},
			Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)),
		}
	}
	result, err := parseMTCBundleResponse(newResponse(bundle), int64(len(bundle)), directory)
	if err != nil || !bytes.Equal(result.PEM, bundle) ||
		!bytes.Equal(result.AnchorID, anchorID) || result.Pending ||
		result.AlternateURL != "https://ca.example.test/acme/provisioner/certificate/id/landmark" {
		t.Fatalf("valid MTC response: %+v, %v", result, err)
	}
	for _, test := range []struct {
		name   string
		change func(*http.Response)
		limit  int64
	}{
		{"limit", func(*http.Response) {}, int64(len(bundle) - 1)},
		{"missing properties", func(r *http.Response) {
			r.Body = io.NopCloser(bytes.NewReader(bundle[len(properties):]))
			r.ContentLength = int64(len(bundle) - len(properties))
		}, int64(len(bundle))},
		{"foreign alternative", func(r *http.Response) {
			r.Header.Set("Link", `<https://other.example.test/certificate>;rel="acme-optional-alternate"`)
		}, int64(len(bundle))},
		{"unexpected content type", func(r *http.Response) {
			r.Header.Set("Content-Type", "application/pem-certificate-chain")
		}, int64(len(bundle))},
		{"compressed response", func(r *http.Response) {
			r.Header.Set("Content-Encoding", "gzip")
		}, int64(len(bundle))},
		{"trailing data", func(r *http.Response) {
			invalid := append(bytes.Clone(bundle), 'X')
			r.Body = io.NopCloser(bytes.NewReader(invalid))
			r.ContentLength = int64(len(invalid))
		}, int64(len(bundle) + 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := newResponse(bundle)
			test.change(response)
			if _, err := parseMTCBundleResponse(response, test.limit, directory); err == nil {
				t.Fatal("invalid MTC response accepted")
			}
		})
	}
	pending := &http.Response{
		StatusCode: http.StatusAccepted,
		Header:     http.Header{"Retry-After": []string{"3"}},
		Body:       io.NopCloser(bytes.NewReader(nil)),
	}
	result, err = parseMTCBundleResponse(pending, int64(len(bundle)), directory)
	if err != nil || !result.Pending || result.RetryAfter != 3*time.Second ||
		len(result.PEM) != 0 {
		t.Fatalf("pending landmark response: %+v, %v", result, err)
	}
	pending.Body = io.NopCloser(bytes.NewReader([]byte("certificate")))
	if _, err := parseMTCBundleResponse(pending, int64(len(bundle)), directory); err == nil {
		t.Fatal("pending landmark carried an unverified certificate")
	}
}

func TestMTCACMEOrigin(t *testing.T) {
	directory := "https://ca.example.test:8443/acme/provisioner/new-account"
	for _, candidate := range []string{
		"https://ca.example.test:8443/acme/provisioner/certificate/id",
		"https://CA.EXAMPLE.TEST:8443/acme/provisioner/certificate/id/landmark",
	} {
		if !sameACMEOrigin(candidate, directory) {
			t.Fatalf("same-origin MTC endpoint rejected: %q", candidate)
		}
	}
	for _, candidate := range []string{
		"http://ca.example.test:8443/acme/provisioner/certificate/id",
		"https://other.example.test:8443/acme/provisioner/certificate/id",
		"https://ca.example.test/acme/provisioner/certificate/id",
		"https://user@ca.example.test:8443/acme/provisioner/certificate/id",
		"https://ca.example.test:8443/acme/provisioner/certificate/id?x=1",
		"https://ca.example.test:8443/acme/provisioner/certificate/id#fragment",
		"https:ca.example.test:8443/acme/provisioner/certificate/id",
	} {
		if sameACMEOrigin(candidate, directory) {
			t.Fatalf("invalid MTC endpoint accepted: %q", candidate)
		}
	}
}

func TestMTCACMERedirectIsNotFollowed(t *testing.T) {
	if err := rejectMTCACMERedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("MTC redirect policy returned %v", err)
	}
	response := &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Header:     http.Header{"Location": []string{"https://other.example.test"}},
		Body:       io.NopCloser(bytes.NewReader(nil)),
	}
	if _, err := parseMTCBundleResponse(response, 1024,
		"https://ca.example.test/acme/new-account"); err == nil {
		t.Fatal("redirect accepted as an MTC certificate")
	}
}

func TestRevokeMTCCertificateRejectsForeignEndpointBeforeNetwork(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewAccount: "https://ca.example.test/acme/new-account",
		RevokeCert: "https://other.example.test/acme/revoke-cert",
	}}
	if err := client.RevokeMTCCertificate([]byte{0x30, 0x00}, nil); err == nil {
		t.Fatal("foreign ACME revocation endpoint was accepted")
	}
}
