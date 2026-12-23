// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/templates"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
)

// Use a real authority and a TLS connection so that HEAD is exercised through
// the HTTP server, including net/http's suppression of the response body.
func TestPublicRouteContracts(t *testing.T) {
	issuer, err := minica.New()
	require.NoError(t, err)
	_, sshKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cfg := &config.Config{
		DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")},
		Templates: &templates.Templates{
			SSH: &templates.SSHTemplates{
				Host: []templates.Template{{
					Name:         "host.tpl",
					Type:         templates.Snippet,
					Path:         "host",
					RequiredData: []string{"Certificate", "Key"},
					Content:      []byte("{{.User.Certificate}} {{.User.Key}}"),
				}},
				User: []templates.Template{{
					Name:    "user.tpl",
					Type:    templates.File,
					Path:    "user",
					Content: []byte("user-config"),
				}},
			},
		},
	}
	auth, err := authority.NewEmbedded(
		authority.WithConfig(cfg),
		authority.WithX509Signer(issuer.Intermediate, issuer.Signer),
		authority.WithX509RootCerts(issuer.Root),
		authority.WithSSHUserSigner(sshKey),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, auth.Shutdown()) })
	for _, role := range []string{"classic", "mtc"} {
		t.Run(role, func(t *testing.T) {
			mount := Route
			if role == "mtc" {
				mount = RouteMTC
			}
			mux := chi.NewRouter()
			mux.Use(middleware.GetHead)
			mount(mux)
			mux.Route("/1.0", func(r chi.Router) { mount(r) })
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mux.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), auth)))
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 5 * time.Second
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			ask := func(method, path, body string, want int) (http.Header, []byte) {
				t.Helper()
				req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
				require.NoError(t, err)
				res, err := client.Do(req)
				require.NoError(t, err)
				defer res.Body.Close()
				response, err := io.ReadAll(res.Body)
				require.NoError(t, err)
				require.Equal(t, want, res.StatusCode, "%s %s", method, path)
				require.Empty(t, res.Header.Get("Location"))
				return res.Header, response
			}
			for _, prefix := range []string{"", "/1.0"} {
				for _, path := range []string{"/roots", "/intermediates", "/federation"} {
					headers, data := ask(http.MethodGet, prefix+path, "", http.StatusOK)
					require.Equal(t, "application/json", headers.Get("Content-Type"))
					var collection RootsResponse
					require.NoError(t, json.Unmarshal(data, &collection))
					require.Len(t, collection.Certificates, 1)
					expected := issuer.Root.Raw
					if path == "/intermediates" {
						expected = issuer.Intermediate.Raw
					}
					require.True(t, bytes.Equal(expected, collection.Certificates[0].Raw), path)
					headers, data = ask(http.MethodHead, prefix+path, "", http.StatusOK)
					require.Equal(t, "application/json", headers.Get("Content-Type"))
					require.Empty(t, data)
				}
				for _, path := range []string{"/re-sign", "/sign-ssh"} {
					ask(http.MethodPost, prefix+path, "{}", http.StatusNotFound)
				}
				ask(http.MethodGet, prefix+"/ssh/get-hosts", "", http.StatusNotFound)
				ask(http.MethodHead, prefix+"/ssh/get-hosts", "", http.StatusNotFound)
				if role == "mtc" {
					ask(http.MethodPost, prefix+"/ssh/config/user", "{}", http.StatusNotFound)
					continue
				}
				ask(http.MethodGet, prefix+"/ssh/hosts", "", http.StatusOK)
				ask(http.MethodPost, prefix+"/renew", "{}", http.StatusBadRequest)
				ask(http.MethodPost, prefix+"/ssh/sign", "{}", http.StatusBadRequest)
				for _, tc := range []struct {
					segment string
					json    string
					want    string
				}{
					{"", `{}`, "user"},
					{"", `{"type":"user"}`, "user"},
					{"/user", `{}`, "user"},
					{"/user", `{"type":"user"}`, "user"},
					{"/host", `{"data":{"Certificate":"host.crt","Key":"host.key"}}`, "host"},
					{"/host", `{"type":"host","data":{"Certificate":"host.crt","Key":"host.key"}}`, "host"},
					{"", `{"type":"host","data":{"Certificate":"host.crt","Key":"host.key"}}`, "host"},
					{"/host", `{}`, ""},
					{"/invalid", `{"type":"user"}`, ""},
					{"/host", `{"type":"user"}`, ""},
					{"/user", `{"type":"host","data":{"Certificate":"host.crt","Key":"host.key"}}`, ""},
					{"/user", `{"type":"host","Type":"user"}`, ""},
					{"/user", `{"type":null}`, ""},
					{"/user", `{}{}`, ""},
					{"/user", `null`, ""},
				} {
					path := prefix + "/ssh/config" + tc.segment
					if tc.want == "" {
						ask(http.MethodPost, path, tc.json, http.StatusBadRequest)
						continue
					}
					_, encoded := ask(http.MethodPost, path, tc.json, http.StatusOK)
					var response SSHConfigResponse
					require.NoError(t, json.Unmarshal(encoded, &response))
					if tc.want == "host" {
						require.Empty(t, response.UserTemplates)
						require.Len(t, response.HostTemplates, 1)
						require.Equal(t, "host.crt host.key", string(response.HostTemplates[0].Content))
					} else {
						require.Empty(t, response.HostTemplates)
						require.Len(t, response.UserTemplates, 1)
						require.Equal(t, "user-config", string(response.UserTemplates[0].Content))
					}
				}
			}
		})
	}
}
