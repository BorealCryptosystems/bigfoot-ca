// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestStrictMutationProblemDistinguishesRejectionFromUncertainty(t *testing.T) {
	client := &ACMEClient{strictResources: true}
	for _, sample := range []struct {
		name          string
		status        int
		mediaType     string
		body          string
		wantUncertain bool
	}{
		{"valid rejection", http.StatusBadRequest, "application/problem+json", `{"type":"urn:ietf:params:acme:error:malformed"}`, false},
		{"malformed rejection", http.StatusBadRequest, "text/html", `<html>proxy</html>`, true},
		{"rate limited", http.StatusTooManyRequests, "application/problem+json", `{"type":"urn:ietf:params:acme:error:rateLimited"}`, true},
		{"server failure", http.StatusInternalServerError, "application/problem+json", `{"type":"urn:ietf:params:acme:error:serverInternal"}`, true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: sample.status,
				Header:     http.Header{"Content-Type": {sample.mediaType}},
				Body:       io.NopCloser(strings.NewReader(sample.body)),
			}
			err := client.readACMEMutationProblemResponse(response)
			var uncertain *ACMEMutationOutcomeUncertainError
			if errors.As(err, &uncertain) != sample.wantUncertain {
				t.Fatalf("wrong mutation outcome classification: %v", err)
			}
			if !sample.wantUncertain {
				var problem *GenericACMEProblemError
				if !errors.As(err, &problem) {
					t.Fatalf("valid ACME rejection type lost: %v", err)
				}
			}
		})
	}
}

func TestReadStrictACMEOrderAuthorizationChallengeFields(t *testing.T) {
	for _, sample := range []struct {
		name      string
		body      string
		target    any
		wantError bool
	}{
		{"order alias", `{"status":"pending","Status":"ready"}`, new(acme.Order), true},
		{"identifier alias", `{"identifier":{"type":"dns","Value":"example.com"}}`, new(acme.Authorization), true},
		{"challenge alias", `{"challenges":[{"type":"http-01","Type":"dns-01"}]}`, new(acme.Authorization), true},
		{"wildcard null", `{"wildcard":null}`, new(acme.Authorization), true},
		{"wildcard false", `{"wildcard":false}`, new(acme.Authorization), false},
		{"challenge valid", `{"type":"http-01","status":"pending","token":"abc"}`, new(acme.Challenge), false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				Header: http.Header{"Content-Type": {"application/json"}},
				Body:   io.NopCloser(strings.NewReader(sample.body)),
			}
			err := readStrictACMEJSON(response, sample.target)
			if (err != nil) != sample.wantError {
				t.Fatalf("response %q: error %v, want error %t", sample.body, err, sample.wantError)
			}
		})
	}
}

func TestStrictACMESuccessFraming(t *testing.T) {
	client := &ACMEClient{strictResources: true}
	for _, sample := range []struct {
		name      string
		status    int
		mediaType string
		body      string
		wantError bool
	}{
		{"created order", http.StatusCreated, "application/json; charset=utf-8", `{"status":"pending"}`, false},
		{"wrong success status", http.StatusOK, "application/json", `{"status":"pending"}`, true},
		{"partial content", http.StatusPartialContent, "application/json", `{"status":"pending"}`, true},
		{"wrong media type", http.StatusCreated, "text/plain", `{"status":"pending"}`, true},
		{"duplicate status", http.StatusCreated, "application/json", `{"status":"pending","status":"ready"}`, true},
		{"case alias", http.StatusCreated, "application/json", `{"status":"pending","Status":"ready"}`, true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: sample.status,
				Header:     http.Header{"Content-Type": {sample.mediaType}},
				Body:       io.NopCloser(strings.NewReader(sample.body)),
			}
			var order acme.Order
			err := client.readACMESuccessJSON(response, http.StatusCreated, &order)
			if (err != nil) != sample.wantError {
				t.Fatalf("status %d: error %v, want error %t", sample.status, err, sample.wantError)
			}
		})
	}
}

func TestStrictACMEChallengeAndFinalizeSemantics(t *testing.T) {
	for _, sample := range []struct {
		challenge acme.Challenge
		valid     bool
	}{
		{acme.Challenge{}, false},
		{acme.Challenge{Type: acme.HTTP01, URL: "https://ca.example/challenge/1", Status: acme.StatusPending}, true},
		{acme.Challenge{Type: acme.HTTP01, URL: "https://ca.example/challenge/1", Status: acme.StatusInvalid}, true},
	} {
		if got := validACMEChallengeResponse(&sample.challenge); got != sample.valid {
			t.Errorf("challenge status %q: got valid %t, want %t", sample.challenge.Status, got, sample.valid)
		}
	}
	for _, sample := range []struct {
		status acme.Status
		valid  bool
	}{
		{"", false},
		{acme.StatusPending, true},
		{acme.StatusReady, true},
		{acme.StatusInvalid, true},
		{acme.StatusProcessing, true},
		{acme.StatusValid, true},
	} {
		if got := validACMEFinalizedOrderResponse(&acme.Order{Status: sample.status}); got != sample.valid {
			t.Errorf("finalize status %q: got valid %t, want %t", sample.status, got, sample.valid)
		}
	}
}

func TestStrictACMEResourceRequiredFields(t *testing.T) {
	order := &acme.Order{
		Status:      acme.StatusPending,
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.com"}},
		FinalizeURL: "https://ca.example/order/1/finalize",
	}
	if !validACMENewOrderResponse(order) || !validACMEOrderSnapshot(order) {
		t.Fatal("complete pending order was rejected")
	}
	order.Identifiers = nil
	if validACMENewOrderResponse(order) || validACMEOrderSnapshot(order) {
		t.Fatal("order without identifiers was accepted")
	}
	authorization := &acme.Authorization{
		Status:     acme.StatusPending,
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.com"},
	}
	if !validACMEAuthorizationResponse(authorization) {
		t.Fatal("complete authorization was rejected")
	}
	authorization.Identifier.Value = ""
	if validACMEAuthorizationResponse(authorization) {
		t.Fatal("authorization without identifier was accepted")
	}
	authorization.Identifier.Value = "example.com"
	authorization.Status = "invented"
	if validACMEAuthorizationResponse(authorization) {
		t.Fatal("unknown authorization status was accepted")
	}
}

func TestStrictACMECertificateResponseFraming(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": {"application/pem-certificate-chain; charset=utf-8"},
		},
	}
	if !validACMECertificateResponse(response) {
		t.Fatal("valid certificate media type was rejected")
	}
	response.Header["Content-Type"] = []string{"application/pem-certificate-chain", "text/plain"}
	if validACMECertificateResponse(response) {
		t.Fatal("ambiguous certificate media type was accepted")
	}
	response.Header["Content-Type"] = []string{"application/pem-certificate-chain"}
	response.StatusCode = http.StatusAccepted
	if validACMECertificateResponse(response) {
		t.Fatal("pending certificate response was accepted as certificate")
	}
}

func TestStrictACMEProblemRejectsNestedAliasAndDuplicateMIME(t *testing.T) {
	for _, sample := range []struct {
		name   string
		header http.Header
		body   string
	}{
		{
			name:   "nested subproblem alias",
			header: http.Header{"Content-Type": {"application/problem+json"}},
			body: `{"type":"urn:ietf:params:acme:error:malformed",` +
				`"subproblems":[{"Type":"urn:ietf:params:acme:error:malformed"}]}`,
		},
		{
			name:   "duplicate media type",
			header: http.Header{"Content-Type": {"application/problem+json", "text/plain"}},
			body:   `{"type":"urn:ietf:params:acme:error:malformed"}`,
		},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				Header: sample.header,
				Body:   io.NopCloser(strings.NewReader(sample.body)),
			}
			var problem genericACMEProblem
			if err := readStrictACMEJSONWithMediaType(response, &problem,
				"application/problem+json", maxGenericACMEProblemBytes); err == nil {
				t.Fatal("ambiguous problem accepted")
			}
		})
	}
}

func TestReadStrictACMEJSONRejectsAmbiguousResponses(t *testing.T) {
	for _, sample := range []struct {
		name      string
		mediaType string
		body      string
	}{
		{"duplicate status", "application/json", `{"status":"valid","status":"deactivated"}`},
		{"nested duplicate", "application/json", `{"meta":{"a":1,"a":2}}`},
		{"duplicate escaped name", "application/json", `{"status":"valid","\u0073tatus":"valid"}`},
		{"wrong MIME", "text/html", `{"status":"valid"}`},
		{"missing MIME", "", `{"status":"valid"}`},
		{"wrong charset", "application/json; charset=latin1", `{"status":"valid"}`},
		{"trailing object", "application/json", `{"status":"valid"}{}`},
		{"oversized", "application/json", `{"value":"` + strings.Repeat("x", maxGenericACMEJSONBytes) + `"}`},
		{"invalid UTF-8", "application/json", string([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'})},
	} {
		t.Run(sample.name, func(t *testing.T) {
			response := &http.Response{
				Header: http.Header{"Content-Type": {sample.mediaType}},
				Body:   io.NopCloser(strings.NewReader(sample.body)),
			}
			var result map[string]any
			if err := readStrictACMEJSON(response, &result); err == nil {
				t.Fatal("ambiguous ACME JSON response accepted")
			}
		})
	}
}

func TestSelectGenericACMEAccountRejectsDuplicateFieldsAndWrongMIME(t *testing.T) {
	for _, sample := range []struct {
		mediaType string
		body      string
	}{
		{"application/json", `{"status":"valid","status":"deactivated","orders":"https://ca.example/orders"}`},
		{"application/json", `{"status":"valid","orders":"https://ca.example/orders","orders":"https://foreign.example/orders"}`},
		{"application/json", `{"status":"deactivated","Status":"valid","orders":"https://ca.example/orders"}`},
		{"application/json", `{"Status":"valid","orders":"https://ca.example/orders"}`},
		{"application/json", `{"status":"valid","Orders":"https://ca.example/orders"}`},
		{"text/plain", `{"status":"valid","orders":"https://ca.example/orders"}`},
	} {
		client := &ACMEClient{dirLoc: "https://ca.example/directory", strictResources: true}
		response := &http.Response{
			Header: http.Header{
				"Content-Type": {sample.mediaType},
				"Location":     {"https://ca.example/account/1"},
			},
			Body: io.NopCloser(strings.NewReader(sample.body)),
		}
		if _, err := client.selectGenericACMEAccount(response); err == nil {
			t.Fatalf("account response %q was accepted", sample.body)
		}
		if client.acc != nil || client.kid != "" {
			t.Fatal("rejected account response changed local state")
		}
	}
}

func TestReadStrictACMEJSONAcceptsUTF8Object(t *testing.T) {
	response := &http.Response{
		Header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}},
		Body:   io.NopCloser(strings.NewReader(`{"status":"valid","meta":{"label":"épreuve"}}`)),
	}
	var result map[string]any
	if err := readStrictACMEJSON(response, &result); err != nil {
		t.Fatal(err)
	}
}

func TestReadStrictACMEJSONRejectsOrdersObjectAliases(t *testing.T) {
	for _, body := range []string{
		`["https://ca.example/order/1"]`,
		`{"Orders":["https://ca.example/order/1"]}`,
		`{"orders":[],"Orders":["https://ca.example/order/1"]}`,
		`{"orders":null}`,
	} {
		response := &http.Response{
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(strings.NewReader(body)),
		}
		var result acmeOrdersResponse
		err := readStrictACMEJSON(response, &result)
		if body == `{"orders":null}` {
			if err != nil || result.Orders != nil {
				t.Fatalf("null orders decoding = %#v, %v", result, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("ambiguous orders response %q accepted", body)
		}
	}
}

func TestNewGenericACMEClientRejectsAmbiguousDirectory(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		name      string
		mediaType string
		body      string
	}{
		{"duplicate", "application/json", `{"newNonce":"https://ca.example/a","newNonce":"https://ca.example/b"}`},
		{"case alias", "application/json", `{"newNonce":"https://ca.example/a","NewNonce":"https://ca.example/b"}`},
		{"noncanonical field", "application/json", `{"NewNonce":"https://ca.example/a"}`},
		{"nested alias", "application/json", `{"meta":{"termsOfService":"https://ca.example/terms","TermsOfService":"https://ca.example/other"}}`},
		{"wrong MIME", "text/plain", `{"newNonce":"https://ca.example/a"}`},
	} {
		t.Run(sample.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", sample.mediaType)
				_, _ = io.WriteString(w, sample.body)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			if _, err := NewGenericACMEClient(GenericACMEClientConfig{
				DirectoryURL: server.URL + "/directory",
				AccountKey:   key,
				RootCAs:      roots,
				Timeout:      time.Second,
			}); err == nil {
				t.Fatal("ambiguous directory response accepted")
			}
		})
	}
}
