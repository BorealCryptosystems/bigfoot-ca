// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestCAHTTPSRouteSurfaces(t *testing.T) {
	for _, test := range []struct {
		name     string
		withDB   bool
		withACME bool
	}{
		{"no database", false, false},
		{"database without ACME provisioner", true, false},
		{"ACME provisioner", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := authority.LoadConfiguration("testdata/ca.json")
			if err != nil {
				t.Fatal(err)
			}
			if test.withDB {
				cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")}
			}
			if test.withACME {
				cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
					&provisioner.ACME{Name: "acme-test", Type: "ACME"})
			}
			instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(test.withDB))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = instance.Stop() })
			request := func(api bool, route string) int {
				t.Helper()
				server := instance.acmeSrv
				if api {
					server = instance.srv
				}
				req := httptest.NewRequest(http.MethodGet, cfg.ACMEPublicURL+route, nil)
				req = req.WithContext(server.BaseContext(nil))
				res := httptest.NewRecorder()
				server.Handler.ServeHTTP(res, req)
				return res.Code
			}
			if got := request(true, "/version"); got != http.StatusOK {
				t.Fatalf("API version = %d", got)
			}
			if got := request(true, "/acme/acme-test/directory"); got != http.StatusNotFound {
				t.Fatalf("ACME route on API listener = %d", got)
			}
			if got := request(false, "/version"); got != http.StatusNotFound {
				t.Fatalf("API route on ACME listener = %d", got)
			}
			want := http.StatusNotFound
			if test.withACME {
				want = http.StatusOK
			}
			if got := request(false, "/acme/acme-test/directory"); got != want {
				t.Fatalf("ACME directory = %d, want %d", got, want)
			}
		})
	}
}

func TestStrictClientAuthOnBothListeners(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")}
	cfg.RequireClientCertificate = true
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Stop() })
	for _, server := range []*tls.Config{instance.srv.TLSConfig, instance.acmeSrv.TLSConfig} {
		if server.ClientAuth != tls.RequireAndVerifyClientCert || server.ClientCAs == nil {
			t.Fatal("one HTTPS listener omitted strict client authentication")
		}
	}
	for _, server := range []struct {
		handler http.Handler
		route   string
	}{
		{instance.srv.Handler, "/health"},
		{instance.acmeSrv.Handler, "/acme/acme-test/directory"},
	} {
		req := httptest.NewRequest(http.MethodGet, cfg.ACMEPublicURL+server.route, nil)
		res := httptest.NewRecorder()
		server.handler.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden {
			t.Fatalf("listener route %s accepted a request without verified TLS client: %d", server.route, res.Code)
		}
	}
}
