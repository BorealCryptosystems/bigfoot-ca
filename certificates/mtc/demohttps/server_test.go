// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package demohttps

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStaticPageAndRefusals(t *testing.T) {
	handler := pageHandler("demo.example.test", []byte("<h1>MTC</h1>"))
	cases := []struct {
		name   string
		method string
		path   string
		host   string
		status int
		body   string
	}{
		{name: "get", method: http.MethodGet, path: "/", host: "demo.example.test", status: http.StatusOK, body: "<h1>MTC</h1>"},
		{name: "head", method: http.MethodHead, path: "/", host: "demo.example.test", status: http.StatusOK},
		{name: "wrong host", method: http.MethodGet, path: "/", host: "other.example.test", status: http.StatusMisdirectedRequest},
		{name: "missing path", method: http.MethodGet, path: "/secret", host: "demo.example.test", status: http.StatusNotFound},
		{name: "write method", method: http.MethodPost, path: "/", host: "demo.example.test", status: http.StatusMethodNotAllowed},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "https://"+test.host+test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if test.body != "" && response.Body.String() != test.body ||
				test.method == http.MethodHead && response.Body.Len() != 0 {
				t.Fatalf("unexpected response body %q", response.Body.String())
			}
		})
	}
}

func TestClientHelloIdentityChecks(t *testing.T) {
	anchor := []byte{0x2a}
	if !hasAnchor([][]byte{{0x2b}, anchor}, anchor) ||
		hasAnchor(nil, anchor) || hasAnchor([][]byte{{0x2b}}, anchor) {
		t.Fatal("requested anchor selection is incorrect")
	}
	if !matchesSNI("DEMO.EXAMPLE.TEST", "demo.example.test") ||
		matchesSNI("other.example.test", "demo.example.test") ||
		matchesSNI("", "demo.example.test") ||
		!matchesSNI("", "127.0.0.1") {
		t.Fatal("SNI policy is incorrect")
	}
}
