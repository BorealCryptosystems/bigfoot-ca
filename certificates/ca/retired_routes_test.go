// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetiredRoutes(t *testing.T) {
	gate := restrictRetiredRoutes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, path := range []string{
		"/1.0/acme/ca/revoke-cert",
		"/2.0/revoke",
		"/2.0/acme/ca/order/1/finalize",
		"/2.0/acme/ca%2Forder/revoke-cert",
		"/sign",
		"/1.0/sign",
		"/renew",
		"/rekey",
		"/1.0/ra/sign",
		"/acme/ca/new-order",
		"/acme/ca/order/1/finalize",
		"/acme/ca/new-account",
		"/admin/provisioners",
		"/acme/ca/new-order?revoke-cert",
		"/acme/ca/order/revoke-cert",
		"/acme/../revoke-cert",
		"/acme//revoke-cert",
		"/acme/ca%2Forder/revoke-cert",
	} {
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("retired route %s = %d", path, w.Code)
		}
	}
	for path, method := range map[string]string{
		"/1.0/revoke":              "POST",
		"/crl":                     "GET",
		"/acme/ca/revoke-cert":     "POST",
		"/acme/ca/new-nonce":       "HEAD",
		"/2.0/acme/ca/revoke-cert": "POST",
		"/2.0/acme/ca/new-nonce":   "HEAD",
		"/2.0/acme/ca/directory":   "GET",
	} {
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != http.StatusNoContent {
			t.Fatalf("revocation route %s = %d", path, w.Code)
		}
	}
}
