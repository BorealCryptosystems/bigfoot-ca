// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestACMELogPrivacy(t *testing.T) {
	const sentinel = "private-order-marker"
	for _, format := range []string{"text", "json", "audit-json", "audit-txt", "common"} {
		t.Run(format, func(t *testing.T) {
			logger, err := New("ca", []byte(fmt.Sprintf(`{"format":%q}`, format)))
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			logger.SetOutput(&out)
			handler := logger.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				NewResponseLogger(w).WithFields(map[string]any{
					"response": sentinel, "orders": []string{sentinel}, "nonce": sentinel,
					"error": fmt.Errorf("order %s", sentinel), "path": sentinel, "ott_sha256": sentinel,
				})
				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusCreated)
				} else {
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			for _, prefix := range []string{"/acme/", "/2.0/acme/", "/%61cme/", "/acme%2F"} {
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					out.Reset()
					req := httptest.NewRequest(method, prefix+"p/order/"+sentinel+"?ref="+sentinel, nil)
					req.Header.Set("User-Agent", sentinel)

					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					logged := out.String()
					if strings.Contains(logged, sentinel) || !strings.Contains(logged, "[redacted]") || !strings.Contains(logged, fmt.Sprint(rec.Code)) {
						t.Fatalf("unsafe or missing access record for %s %s", method, prefix)
					}
				}
			}
		})
	}
}

func TestACMERefererPreservesUnrelatedAudit(t *testing.T) {
	logger, err := New("ca", []byte(`{"format":"audit-json"}`))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	logger.SetOutput(&out)
	handler := logger.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		NewResponseLogger(w).WithFields(map[string]any{"serial": "12345"})
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/admin/provisioners/acme/policy", nil)
	req.Header.Set("Referer", "https://issuer.invalid/2.0/acme/p/order/private-order-marker")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if strings.Contains(out.String(), "private-order-marker") || !strings.Contains(out.String(), "12345") {
		t.Fatal("referer leaked or audit field lost")
	}
}
