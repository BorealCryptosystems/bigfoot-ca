// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestSLHProofAdminRouteBinding(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/admin", func(r chi.Router) {
		r.MethodFunc(http.MethodGet, "/admins/{id}",
			func(w http.ResponseWriter, request *http.Request) {
				target, err := slhProofAdminTargetFromRequest(request)
				if err != nil {
					t.Error(err)
					return
				}
				if target.Method != http.MethodGet ||
					target.Route != "admin:get:/admins/{id}" ||
					target.Parameters["path:id"] != "admin-1" ||
					target.Parameters["query"] != "cursor=a&limit=2" {
					t.Fatalf("route binding is wrong: %#v", target)
				}
				w.WriteHeader(http.StatusNoContent)
			})
	})
	request := httptest.NewRequest(http.MethodGet,
		"/admin/admins/admin-1?limit=2&cursor=a", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("route was not exercised: %d", response.Code)
	}
}

func TestSLHProofAdminRejectsDuplicateQuery(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/admin", func(r chi.Router) {
		r.MethodFunc(http.MethodGet, "/admins", func(w http.ResponseWriter,
			request *http.Request,
		) {
			if _, err := slhProofAdminTargetFromRequest(request); err == nil {
				t.Error("duplicate query accepted")
			}
		})
	})
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(
		http.MethodGet, "/admin/admins?cursor=a&cursor=b", nil))
}

func TestSLHProofAdminConditionalRouteBinding(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		pattern    string
		url        string
		wantRoute  string
		wantParams map[string]string
	}{
		{
			name: "authority policy", method: http.MethodGet,
			pattern: "/policy", url: "/admin/policy?cursor=a%20b",
			wantRoute:  "admin:get:/policy",
			wantParams: map[string]string{"query": "cursor=a+b"},
		},
		{
			name: "EAB delete", method: http.MethodDelete,
			pattern:   "/acme/eab/{provisionerName}/{id}",
			url:       "/admin/acme/eab/acme-1/key-2?force=true",
			wantRoute: "admin:delete:/acme/eab/{provisionerName}/{id}",
			wantParams: map[string]string{
				"path:provisionerName": "acme-1", "path:id": "key-2",
				"query": "force=true",
			},
		},
		{
			name: "ACME policy reference", method: http.MethodGet,
			pattern:   "/acme/policy/{provisionerName}/reference/{reference}",
			url:       "/admin/acme/policy/acme-1/reference/ref-2",
			wantRoute: "admin:get:/acme/policy/{provisionerName}/reference/{reference}",
			wantParams: map[string]string{
				"path:provisionerName": "acme-1", "path:reference": "ref-2",
				"query": "",
			},
		},
		{
			name: "webhook delete", method: http.MethodDelete,
			pattern:   "/provisioners/{provisionerName}/webhooks/{webhookName}",
			url:       "/admin/provisioners/jwk-1/webhooks/hook-2?mode=on",
			wantRoute: "admin:delete:/provisioners/{provisionerName}/webhooks/{webhookName}",
			wantParams: map[string]string{
				"path:provisionerName": "jwk-1", "path:webhookName": "hook-2",
				"query": "mode=on",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := chi.NewRouter()
			router.Route("/admin", func(r chi.Router) {
				r.MethodFunc(tc.method, tc.pattern, func(w http.ResponseWriter,
					request *http.Request,
				) {
					target, err := slhProofAdminTargetFromRequest(request)
					if err != nil {
						t.Error(err)
						return
					}
					if target.Method != tc.method || target.Route != tc.wantRoute ||
						len(target.Parameters) != len(tc.wantParams) {
						t.Fatalf("wrong administrative target: %#v", target)
					}
					for key, value := range tc.wantParams {
						if target.Parameters[key] != value {
							t.Fatalf("wrong %s: %q", key, target.Parameters[key])
						}
					}
					w.WriteHeader(http.StatusNoContent)
				})
			})
			response := httptest.NewRecorder()
			router.ServeHTTP(response,
				httptest.NewRequest(tc.method, tc.url, nil))
			if response.Code != http.StatusNoContent {
				t.Fatalf("route was not exercised: %d", response.Code)
			}
		})
	}
}
