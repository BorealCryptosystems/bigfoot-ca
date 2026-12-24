// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package monitoring

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/newrelic/go-agent/v3/newrelic"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrivateRequestsKeepProtocolResponse(t *testing.T) {
	app, err := newrelic.NewApplication(newrelic.ConfigEnabled(false))
	if err != nil {
		t.Fatal(err)
	}
	const ref = "https://issuer.invalid/acme/p/order/marker"
	for _, path := range []string{"/acme/p/order/marker", "/2.0/acme/p/authz/marker", "/health"} {
		for _, status := range []int{http.StatusCreated, http.StatusForbidden} {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("Referer", ref)
			out := httptest.NewRecorder()
			newRelicMiddleware(app)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path || r.Referer() != ref {
					t.Fatal("request changed")
				}
				logging.NewResponseLogger(w).WithFields(map[string]any{"response": ref})
				w.Header().Set("Location", ref)
				w.WriteHeader(status)
			})).ServeHTTP(out, req)
			if out.Code != status || out.Header().Get("Location") != ref {
				t.Fatal("response changed")
			}
		}
	}
}
