// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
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
		{name: "duplicate status", body: []byte(`{"status":"pending","status":"valid"}`), limit: 1024},
		{name: "case alias status", body: []byte(`{"status":"pending","Status":"valid"}`), limit: 1024},
		{name: "missing status", body: []byte(`{"certificate":"https://ca.example.test/cert"}`), limit: int64(len(body))},
		{name: "redirect", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.StatusCode = http.StatusTemporaryRedirect }},
		{name: "compressed", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }},
		{name: "wrong content type", body: body, limit: int64(len(body)), change: func(r *http.Response) { r.Header.Set("Content-Type", "text/plain") }},
		{name: "duplicate content type", body: body, limit: int64(len(body)), change: func(r *http.Response) {
			r.Header["Content-Type"] = []string{"application/json", "text/plain"}
		}},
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

type interruptedMTCBody struct{}

func (interruptedMTCBody) Read([]byte) (int, error) {
	return 0, context.Canceled
}

func TestMTCReadBodyInterruptionPreservesUncertainty(t *testing.T) {
	for _, sample := range []struct {
		name      string
		status    int
		mediaType string
		read      func(*http.Response) error
	}{
		{"order", http.StatusOK, "application/json", func(response *http.Response) error {
			_, err := parseMTCOrderResponse(response, 1024)
			return err
		}},
		{"certificate", http.StatusOK, mtcPEMMediaType, func(response *http.Response) error {
			_, err := parseMTCBundleResponse(response, 1024,
				"https://ca.example.test/acme/certificate/1")
			return err
		}},
		{"pending", http.StatusAccepted, "", func(response *http.Response) error {
			_, err := parseMTCBundleResponse(response, 1024,
				"https://ca.example.test/acme/certificate/1")
			return err
		}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: sample.status,
				Header:     http.Header{"Content-Type": {sample.mediaType}},
				Body:       io.NopCloser(interruptedMTCBody{}),
			}
			err := sample.read(response)
			var uncertain *ACMEMutationOutcomeUncertainError
			if !errors.As(err, &uncertain) || !errors.Is(err, context.Canceled) {
				t.Fatalf("body interruption lost its cause and uncertainty: %v", err)
			}
		})
	}
}

func TestMTCCompletedOversizedBodyIsNotAnInterruption(t *testing.T) {
	for _, sample := range []struct {
		name      string
		mediaType string
		read      func(*http.Response) error
	}{
		{"order", "application/json", func(response *http.Response) error {
			_, err := parseMTCOrderResponse(response, 1024)
			return err
		}},
		{"certificate", mtcPEMMediaType, func(response *http.Response) error {
			_, err := parseMTCBundleResponse(response, 1024,
				"https://ca.example.test/acme/certificate/1")
			return err
		}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": {sample.mediaType}},
				ContentLength: -1,
				Body:          io.NopCloser(strings.NewReader(strings.Repeat("x", 1025))),
			}
			err := sample.read(response)
			var uncertain *ACMEMutationOutcomeUncertainError
			if err == nil || errors.As(err, &uncertain) {
				t.Fatalf("complete oversized body was treated as an interruption: %v", err)
			}
		})
	}
}

func TestMTCReadHTTPErrorClassifiesStatusWithoutRemoteDetail(t *testing.T) {
	client := &ACMEClient{strictResources: true}
	for _, sample := range []struct {
		name          string
		status        int
		mediaType     string
		body          string
		temporary     bool
		problemType   string
		wantRetryTime bool
	}{
		{"ACME rejection", http.StatusBadRequest, "application/problem+json", `{"type":"urn:ietf:params:acme:error:caa","detail":"secret-marker"}`, false, "urn:ietf:params:acme:error:caa", false},
		{"HTML rejection", http.StatusBadRequest, "text/html", `<html>secret-marker</html>`, false, "", false},
		{"timeout", http.StatusRequestTimeout, "text/html", `<html>secret-marker</html>`, true, "", true},
		{"rate limited", http.StatusTooManyRequests, "application/problem+json", `{"type":"urn:ietf:params:acme:error:rateLimited"}`, true, "urn:ietf:params:acme:error:rateLimited", true},
		{"server unavailable", http.StatusServiceUnavailable, "text/html", `<html>secret-marker</html>`, true, "", true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: sample.status,
				Header: http.Header{
					"Content-Type": {sample.mediaType},
					"Retry-After":  {"10"},
				},
				Body: io.NopCloser(strings.NewReader(sample.body)),
			}
			err := client.mtcReadHTTPError(response)
			var status *MTCReadHTTPError
			if !errors.As(err, &status) || status.StatusCode != sample.status ||
				status.Temporary != sample.temporary || strings.Contains(err.Error(), "secret-marker") {
				t.Fatalf("wrong MTC read classification: %v, %#v", err, status)
			}
			var problem *GenericACMEProblemError
			if errors.As(err, &problem) != (sample.problemType != "") {
				t.Fatalf("wrong ACME problem classification: %v", err)
			}
			if problem != nil && problem.Type != sample.problemType {
				t.Fatalf("wrong ACME problem type: %q", problem.Type)
			}
			if sample.wantRetryTime && status.RetryAfter != 10*time.Second {
				t.Fatalf("Retry-After lost: %v", status.RetryAfter)
			}
			if !sample.wantRetryTime && status.RetryAfter != 0 {
				t.Fatalf("permanent rejection advertised a retry: %v", status.RetryAfter)
			}
		})
	}
}

func TestMTCReadMethodsExposeTemporaryHTTPStatus(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://ca.example.test/acme/resource/1"
	signedRequests := 0
	client := &ACMEClient{
		Key:    key,
		kid:    "https://ca.example.test/acme/account/1",
		dirLoc: "https://ca.example.test/acme/directory",
		dir: &acmeAPI.Directory{
			NewAccount: "https://ca.example.test/acme/new-account",
			NewNonce:   "https://ca.example.test/acme/new-nonce",
		},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method == http.MethodGet {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			signedRequests++
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header: http.Header{
					"Content-Type": {"application/problem+json"},
					"Retry-After":  {"10"},
				},
				Body:    io.NopCloser(strings.NewReader(`{"type":"urn:ietf:params:acme:error:rateLimited"}`)),
				Request: request,
			}, nil
		})},
	}
	for _, fetch := range []struct {
		name string
		run  func() error
	}{
		{"order", func() error {
			_, err := client.FetchMTCOrder(endpoint, 1024)
			return err
		}},
		{"certificate", func() error {
			_, err := client.FetchMTCBundle(endpoint, 1024)
			return err
		}},
	} {
		t.Run(fetch.name, func(t *testing.T) {
			before := signedRequests
			var result *MTCReadHTTPError
			if err := fetch.run(); !errors.As(err, &result) ||
				!result.Temporary || result.StatusCode != http.StatusTooManyRequests ||
				result.RetryAfter != 10*time.Second || signedRequests != before+1 {
				t.Fatalf("HTTP 429 classification lost: %v, %#v", err, result)
			}
		})
	}
}

func TestMTCReadProblemBodyIsBounded(t *testing.T) {
	body := []byte(`{"type":"urn:ietf:params:acme:error:rateLimited","padding":"` +
		strings.Repeat("x", maxGenericACMEProblemBytes+100) + `"}`)
	reader := bytes.NewReader(body)
	response := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Content-Type": {"application/problem+json"}},
		Body:       io.NopCloser(reader),
	}
	err := (&ACMEClient{strictResources: true}).mtcReadHTTPError(response)
	var status *MTCReadHTTPError
	var problem *GenericACMEProblemError
	if !errors.As(err, &status) || status.StatusCode != http.StatusTooManyRequests ||
		!status.Temporary || errors.As(err, &problem) || reader.Len() == 0 {
		t.Fatalf("oversized problem body was not bounded: err=%v, unread=%d", err, reader.Len())
	}
}

func TestMTCReadTransportFailureAndCancellationAreUncertain(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://ca.example.test/acme/resource/1"
	for _, sample := range []struct {
		name     string
		cancel   bool
		redirect bool
	}{
		{"transport", false, false},
		{"cancel", true, false},
		{"redirect", false, true},
	} {
		for _, resource := range []string{"order", "bundle"} {
			t.Run(sample.name+"/"+resource, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				signedRequests := 0
				client := &ACMEClient{
					Key:             key,
					kid:             "https://ca.example.test/acme/account/1",
					dirLoc:          "https://ca.example.test/acme/directory",
					strictResources: true,
					dir: &acmeAPI.Directory{
						NewAccount: "https://ca.example.test/acme/new-account",
						NewNonce:   "https://ca.example.test/acme/new-nonce",
					},
					client: &http.Client{CheckRedirect: rejectMTCACMERedirect,
						Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
							if request.Method == http.MethodGet {
								return &http.Response{
									StatusCode: http.StatusNoContent,
									Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
									Body:       io.NopCloser(strings.NewReader("")),
									Request:    request,
								}, nil
							}
							signedRequests++
							if sample.cancel {
								cancel()
								return nil, request.Context().Err()
							}
							if sample.redirect {
								return &http.Response{
									StatusCode: http.StatusFound,
									Header:     http.Header{"Location": {"https://foreign.example.test/redirect"}},
									Body:       io.NopCloser(strings.NewReader("")),
									Request:    request,
								}, nil
							}
							return nil, errors.New("transport unavailable")
						})},
				}
				var readErr error
				if resource == "order" {
					_, readErr = client.FetchMTCOrderContext(ctx, endpoint, 1024)
				} else {
					_, readErr = client.FetchMTCBundleContext(ctx, endpoint, 1024)
				}
				var uncertain *ACMEMutationOutcomeUncertainError
				if !errors.As(readErr, &uncertain) || signedRequests != 1 ||
					sample.cancel && !errors.Is(readErr, context.Canceled) {
					t.Fatalf("lost read outcome was misclassified or repeated: %v, requests=%d", readErr, signedRequests)
				}
			})
		}
	}
}

func TestFetchMTCOrderRejectsForeignOriginBeforeNetwork(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewAccount: "https://ca.example.test/acme/provisioner/new-account",
	}, dirLoc: "https://ca.example.test/acme/directory", strictResources: true}
	if _, err := client.FetchMTCOrder(
		"https://foreign.example.test/acme/provisioner/order/1", 1024,
	); err == nil {
		t.Fatal("foreign-origin MTC order URL was accepted")
	}
}

func TestStrictFetchMTCOrderUsesRequestedURLNotBodyID(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const orderURL = "https://secondary.example.test/acme/order/1?cursor=%2F"
	client := &ACMEClient{
		Key:    key,
		kid:    "https://ca.example.test/acme/account/1",
		dirLoc: "https://ca.example.test/acme/directory",
		allowedOrigins: []string{
			"https://secondary.example.test",
		},
		dir: &acmeAPI.Directory{
			NewAccount: "https://ca.example.test/acme/new-account",
			NewNonce:   "https://ca.example.test/acme/new-nonce",
		},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != orderURL {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{"id":"https://foreign.example/order/9",` +
					`"status":"processing","identifiers":[{"type":"dns","value":"example.test"}],` +
					`"finalize":"https://secondary.example.test/acme/finalize/1"}`)),
				Request: request,
			}, nil
		})},
	}
	order, err := client.FetchMTCOrder(orderURL, 1024)
	if err != nil || order.ID != orderURL {
		t.Fatalf("MTC order body id became authoritative: %v, %#v", err, order)
	}
}

func TestFinalizeMTCOrderRejectsForeignOriginBeforeNetwork(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewAccount: "https://ca.example.test/acme/provisioner/new-account",
	}, dirLoc: "https://ca.example.test/acme/directory", strictResources: true}
	csr := &x509.CertificateRequest{Raw: []byte{0x30, 0x00}}
	if err := client.FinalizeMTCOrder(
		"https://foreign.example.test/acme/provisioner/order/1/finalize",
		csr,
	); err == nil {
		t.Fatal("foreign-origin MTC finalize URL was accepted")
	}
}

func TestMTCMethodsRejectUnapprovedURLsBeforeAnyRequest(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const foreign = "https://foreign.example.test/acme/resource/1"
	for _, sample := range []struct {
		name string
		run  func(*ACMEClient) error
	}{
		{"order", func(client *ACMEClient) error {
			_, err := client.FetchMTCOrder(foreign, 1024)
			return err
		}},
		{"bundle", func(client *ACMEClient) error {
			_, err := client.FetchMTCBundle(foreign, 1024)
			return err
		}},
		{"finalize", func(client *ACMEClient) error {
			return client.FinalizeMTCOrder(foreign, &x509.CertificateRequest{Raw: []byte{0x30, 0x00}})
		}},
		{"revoke", func(client *ACMEClient) error {
			return client.RevokeMTCCertificate([]byte{0x30, 0x00}, nil)
		}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			requests := 0
			client := &ACMEClient{
				Key:             key,
				kid:             "https://ca.example.test/acme/account/1",
				dirLoc:          "https://ca.example.test/acme/directory",
				strictResources: true,
				dir: &acmeAPI.Directory{
					NewAccount: "https://ca.example.test/acme/new-account",
					NewNonce:   "https://ca.example.test/acme/new-nonce",
					RevokeCert: foreign,
				},
				client: &http.Client{Transport: clientTransportFunc(func(*http.Request) (*http.Response, error) {
					requests++
					return nil, errors.New("request crossed URL boundary")
				})},
			}
			if err := sample.run(client); err == nil || requests != 0 {
				t.Fatalf("unapproved URL crossed boundary: err=%v, requests=%d", err, requests)
			}
		})
	}
}

func TestValidateMTCFinalizeResponse(t *testing.T) {
	for _, sample := range []struct {
		name      string
		status    int
		mediaType string
		body      string
		wantError bool
	}{
		{"valid", http.StatusOK, "application/json", `{"status":"processing","identifiers":[{"type":"dns","value":"example.com"}],"finalize":"https://ca.example/finalize"}`, false},
		{"accepted is not finalized", http.StatusAccepted, "application/json", `{"status":"processing"}`, true},
		{"wrong media type", http.StatusOK, "text/plain", `{"status":"processing"}`, true},
		{"duplicate status", http.StatusOK, "application/json", `{"status":"processing","status":"valid"}`, true},
		{"missing status", http.StatusOK, "application/json", `{}`, true},
		{"invalid issuance is still an order", http.StatusOK, "application/json", `{"status":"invalid","identifiers":[{"type":"dns","value":"example.com"}],"finalize":"https://ca.example/finalize"}`, false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: sample.status,
				Header:     http.Header{"Content-Type": {sample.mediaType}},
				Body:       io.NopCloser(strings.NewReader(sample.body)),
			}
			err := validateMTCFinalizeResponse(response, true)
			if (err != nil) != sample.wantError {
				t.Fatalf("status %d: error %v, want error %t", sample.status, err, sample.wantError)
			}
			if sample.wantError {
				var uncertain *ACMEMutationOutcomeUncertainError
				if !errors.As(err, &uncertain) {
					t.Fatalf("unusable MTC finalize response was treated as certain: %v", err)
				}
			}
		})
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
	certificateURL := "https://ca.example.test/acme/provisioner/certificate/id"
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
	result, err := parseMTCBundleResponse(newResponse(bundle), int64(len(bundle)), certificateURL)
	if err != nil || !bytes.Equal(result.PEM, bundle) ||
		!bytes.Equal(result.AnchorID, anchorID) || result.Pending ||
		len(result.AlternateURLs) != 1 ||
		result.AlternateURLs[0] != "https://ca.example.test/acme/provisioner/certificate/id/landmark" {
		t.Fatalf("valid MTC response: %+v, %v", result, err)
	}
	for _, test := range []struct {
		name   string
		change func(*http.Response)
		limit  int64
	}{
		{"limit", func(*http.Response) {}, int64(len(bundle) - 1)},
		{"missing properties with properties media type", func(r *http.Response) {
			r.Body = io.NopCloser(bytes.NewReader(bundle[len(properties):]))
			r.ContentLength = int64(len(bundle) - len(properties))
		}, int64(len(bundle))},
		{"unexpected content type", func(r *http.Response) {
			r.Header.Set("Content-Type", "text/plain")
		}, int64(len(bundle))},
		{"duplicate content type", func(r *http.Response) {
			r.Header["Content-Type"] = []string{mtcPropertiesMediaType, "text/plain"}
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
			if _, err := parseMTCBundleResponse(response, test.limit, certificateURL); err == nil {
				t.Fatal("invalid MTC response accepted")
			}
		})
	}
	unsafeLink := newResponse(bundle)
	unsafeLink.Header.Set("Link",
		`<https://other.example.test/certificate>;rel="acme-optional-alternate"`)
	result, err = parseMTCBundleResponse(unsafeLink, int64(len(bundle)), certificateURL)
	if err != nil || !bytes.Equal(result.PEM, bundle) ||
		result.AlternateError == nil || len(result.AlternateURLs) != 0 {
		t.Fatalf("unsafe optional link affected standalone: %+v, %v", result, err)
	}
	pending := &http.Response{
		StatusCode: http.StatusAccepted,
		Header:     http.Header{"Retry-After": []string{"3"}},
		Body:       io.NopCloser(bytes.NewReader(nil)),
	}
	result, err = parseMTCBundleResponse(pending, int64(len(bundle)), certificateURL)
	if err != nil || !result.Pending || result.RetryAfter != 3*time.Second ||
		len(result.PEM) != 0 {
		t.Fatalf("pending landmark response: %+v, %v", result, err)
	}
	pending.Body = io.NopCloser(bytes.NewReader([]byte("certificate")))
	if _, err := parseMTCBundleResponse(pending, int64(len(bundle)), certificateURL); err == nil {
		t.Fatal("pending landmark carried an unverified certificate")
	}
}

func TestMTCACMEOrigin(t *testing.T) {
	directory := "https://ca.example.test:8443/acme/provisioner/new-account"
	for _, candidate := range []string{
		"https://ca.example.test:8443/acme/provisioner/certificate/id",
		"https://CA.EXAMPLE.TEST:8443/acme/provisioner/certificate/id/landmark",
		"https://ca.example.test:8443/acme/provisioner/certificate/id?cursor=2&x=%2F",
		"https://ca.example.test:8443/acme/provisioner/certificate/i%2Fd?x=%2f&tag=a'b",
	} {
		if !sameACMEOrigin(candidate, directory) {
			t.Fatalf("same-origin MTC endpoint rejected: %q", candidate)
		}
		request, err := http.NewRequest(http.MethodPost, candidate, nil)
		if err != nil || request.URL.String() != candidate {
			t.Fatalf("signed ACME URL differs from HTTP URL: %q, %v", candidate, err)
		}
	}
	for _, candidate := range []string{
		"http://ca.example.test:8443/acme/provisioner/certificate/id",
		"https://other.example.test:8443/acme/provisioner/certificate/id",
		"https://ca.example.test/acme/provisioner/certificate/id",
		"https://user@ca.example.test:8443/acme/provisioner/certificate/id",
		"https://ca.example.test:8443/acme/provisioner/certificate/id?x=%0A",
		"https://ca.example.test:8443/acme/provisioner/certificate/id%0A",
		"https://ca.example.test:8443/acme/provisioner/certificate/id?x=%ZZ",
		"https://ca.example.test:8443/acme/provisioner/certificate/id#",
		"https://ca.example.test:8443/acme/provisioner/certificate/id?x=1\r\nX-Test: evil",
		"https://ca.example.test:8443/acme/provisioner/certificate/id\\other",
		"https://ca.example.test:8443/" + strings.Repeat("x", maxGenericACMEURLBytes),
		"https://ca.example.test:8443/acme/provisioner/certificate/id#fragment",
		"https:ca.example.test:8443/acme/provisioner/certificate/id",
	} {
		if sameACMEOrigin(candidate, directory) {
			t.Fatalf("invalid MTC endpoint accepted: %q", candidate)
		}
	}
}

func TestMTCAlternateURLUsesOnlyExplicitlyApprovedOrigin(t *testing.T) {
	const certificateURL = "https://ca.example.test/acme/certificate/1"
	client := &ACMEClient{
		dirLoc:          "https://ca.example.test/acme/directory",
		allowedOrigins:  []string{"https://mirror.example.test"},
		strictResources: true,
	}
	const approved = "https://mirror.example.test/acme/certificate/1/relative?view=%2F"
	got, err := mtcAlternateURLsWithPolicy([]string{
		"<" + approved + ">; rel=acme-optional-alternate",
	}, certificateURL, client.validMTCResourceURL)
	if err != nil || !reflect.DeepEqual(got, []string{approved}) {
		t.Fatalf("approved MTC alternate was lost or rewritten: %v, %v", got, err)
	}
	if _, err := mtcAlternateURLsWithPolicy([]string{
		"<https://foreign.example.test/acme/certificate/1/relative>; rel=acme-optional-alternate",
	}, certificateURL, client.validMTCResourceURL); err == nil {
		t.Fatal("unapproved MTC alternate was accepted")
	}
}

func TestMTCAlternateURLsResolveAndRejectUnsafeLinks(t *testing.T) {
	certificateURL := "https://ca.example.test:8443/acme/certificate/id?view=standalone"
	links := []string{
		`<id/landmark?cursor=2&token=%2F>; title="one,two"; rel="other acme-optional-alternate", <?view=relative>; rel=acme-optional-alternate`,
	}
	got, err := mtcAlternateURLs(links, certificateURL)
	want := []string{
		"https://ca.example.test:8443/acme/certificate/id/landmark?cursor=2&token=%2F",
		"https://ca.example.test:8443/acme/certificate/id?view=relative",
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("relative MTC alternatives: got %v, want %v, err %v", got, want, err)
	}
	for _, test := range []struct {
		name string
		link string
	}{
		{"foreign host", `<https://other.example.test/acme/certificate>; rel=acme-optional-alternate`},
		{"scheme relative foreign host", `<//other.example.test/acme/certificate>; rel=acme-optional-alternate`},
		{"foreign port", `<https://ca.example.test/acme/certificate>; rel=acme-optional-alternate`},
		{"downgrade", `<http://ca.example.test:8443/acme/certificate>; rel=acme-optional-alternate`},
		{"credentials", `<https://user@ca.example.test:8443/acme/certificate>; rel=acme-optional-alternate`},
		{"fragment", `<?view=relative#fragment>; rel=acme-optional-alternate`},
		{"query control", `<?view=%0a>; rel=acme-optional-alternate`},
		{"malformed escape", `<?view=%ZZ>; rel=acme-optional-alternate`},
		{"backslash", `<..\\admin>; rel=acme-optional-alternate`},
		{"duplicate", `<?view=relative>; rel=acme-optional-alternate, <?view=relative>; rel=acme-optional-alternate`},
		{"duplicate rel after empty rel", `<?view=relative>; rel=""; rel=acme-optional-alternate`},
		{"tab between relations", `<?view=relative>; rel="other` + "\t" + `acme-optional-alternate"`},
		{"unicode space between relations", `<?view=relative>; rel="other` + "\u00a0" + `acme-optional-alternate"`},
		{"unicode case fold relation", `<?view=relative>; rel="acme-optıonal-alternate"`},
		{"quoted pair yields invalid relation character", `<?view=relative>; rel="other\" acme-optional-alternate"`},
		{"same resource", `<?view=standalone>; rel=acme-optional-alternate`},
		{"header too large", `<` + strings.Repeat("a", maxGenericACMELinkBytes) + `>; rel=acme-optional-alternate`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := mtcAlternateURLs([]string{test.link}, certificateURL); err == nil {
				t.Fatal("unsafe MTC alternate URL accepted")
			}
		})
	}
}

func TestMTCAlternateLinkContextAndExactTarget(t *testing.T) {
	certificateURL := "https://ca.example.test/acme/certificate/id"
	for _, test := range []struct {
		name string
		link string
		want []string
	}{
		{
			name: "absolute dot segments preserved before JWS",
			link: `<https://ca.example.test/acme/certificate/../other>; rel=acme-optional-alternate`,
			want: []string{"https://ca.example.test/acme/certificate/../other"},
		},
		{
			name: "relation case insensitive",
			link: `<?view=relative>; rel=ACME-OPTIONAL-ALTERNATE`,
			want: []string{"https://ca.example.test/acme/certificate/id?view=relative"},
		},
		{
			name: "HTTP quoted pair is not a Go escape",
			link: `<?view=relative>; rel="not\x20acme-optional-alternate"`,
		},
		{
			name: "foreign anchor changes link context",
			link: `<?view=relative>; rel=acme-optional-alternate; anchor="https://other.example.test/cert"`,
		},
		{
			name: "foreign anchor with BWS changes link context",
			link: `<?view=relative>; rel=acme-optional-alternate; anchor = "https://other.example.test/cert"`,
		},
		{
			name: "relation with BWS is recognized",
			link: `<?view=relative>; rel = "acme-optional-alternate"`,
			want: []string{"https://ca.example.test/acme/certificate/id?view=relative"},
		},
		{
			name: "same anchor retains context",
			link: `<?view=relative>; rel=acme-optional-alternate; anchor="https://ca.example.test/acme/certificate/id"`,
			want: []string{"https://ca.example.test/acme/certificate/id?view=relative"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := mtcAlternateURLs([]string{test.link}, certificateURL)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("link %q: got %v, want %v, err %v", test.link, got, test.want, err)
			}
			if test.name == "absolute dot segments preserved before JWS" {
				request, err := http.NewRequest(http.MethodPost, got[0], nil)
				if err != nil || request.URL.RequestURI() != "/acme/certificate/../other" {
					t.Fatalf("absolute target changed on HTTP request: %v, %v", request, err)
				}
			}
		})
	}
}

func TestMTCBundleWithoutOptionalProperties(t *testing.T) {
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})
	response := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{mtcPEMMediaType + "; charset=us-ascii"}},
		Body:          io.NopCloser(bytes.NewReader(certificate)),
		ContentLength: int64(len(certificate)),
	}
	result, err := parseMTCBundleResponse(response, int64(len(certificate)),
		"https://ca.example.test/acme/certificate/id")
	if err != nil || !bytes.Equal(result.PEM, certificate) ||
		len(result.AnchorID) != 0 || len(result.Groups) != 0 {
		t.Fatalf("PEM without optional properties: %+v, %v", result, err)
	}
}

func TestMTCRetryAfterOptionalFormats(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		value string
		want  time.Duration
	}{
		{"3", 3 * time.Second},
		{now.Add(5 * time.Second).Format(http.TimeFormat), 5 * time.Second},
		{"", 0},
		{"invalid", 0},
		{"0", 0},
		{"18446744073709551615", 0},
	} {
		if got := mtcRetryAfter(test.value, now); got != test.want {
			t.Errorf("Retry-After %q: got %v, want %v", test.value, got, test.want)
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
