// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/scep"
)

type revocationProbe struct {
	revoked bool
	err     error
	calls   int
}

func (p *revocationProbe) IsRevoked(string) (bool, error) {
	p.calls++
	return p.revoked, p.err
}

func TestStrictClientAuthConfiguration(t *testing.T) {
	encoded, err := os.ReadFile("testdata/secrets/root_ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("root certificate PEM is absent")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	configured := &tls.Config{GetCertificate: identity}
	if err := configureStrictClientAuth(configured, []*x509.Certificate{root}); err != nil {
		t.Fatalf("valid strict configuration rejected: %v", err)
	}
	if configured.ClientAuth != tls.RequireAndVerifyClientCert || configured.ClientCAs == nil {
		t.Fatal("strict client authentication was not configured")
	}
	for name, candidate := range map[string]struct {
		server *tls.Config
		roots  []*x509.Certificate
	}{
		"no identity": {server: &tls.Config{}, roots: []*x509.Certificate{root}},
		"no roots":    {server: &tls.Config{GetCertificate: identity}},
		"invalid root": {
			server: &tls.Config{GetCertificate: identity},
			roots:  []*x509.Certificate{{IsCA: false}},
		},
		"dynamic override": {
			server: &tls.Config{
				GetCertificate:     identity,
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil },
			},
			roots: []*x509.Certificate{root},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := configureStrictClientAuth(candidate.server, candidate.roots); err == nil {
				t.Fatal("invalid strict TLS configuration accepted")
			}
		})
	}
}

func TestStrictClientAuthChecksEveryRequest(t *testing.T) {
	checker := &revocationProbe{}
	served := 0
	handler := requireUnrevokedTLSClient(checker, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served++
		w.WriteHeader(http.StatusNoContent)
	}))
	now := time.Now()
	client := &x509.Certificate{
		SerialNumber: big.NewInt(17),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Minute),
	}
	connection := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{client},
		VerifiedChains:   [][]*x509.Certificate{{client}},
	}
	request := func(state *tls.ConnectionState) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://ca.example/health", nil)
		r.TLS = state
		handler.ServeHTTP(recorder, r)
		return recorder
	}
	if got := request(connection).Code; got != http.StatusNoContent {
		t.Fatalf("valid client status = %d", got)
	}
	checker.revoked = true
	if got := request(connection).Code; got != http.StatusForbidden {
		t.Fatalf("revoked client status = %d", got)
	}
	checker.revoked = false
	checker.err = errors.New("revocation store unavailable")
	response := request(connection)
	if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), checker.err.Error()) {
		t.Fatal("revocation failure did not fail closed without disclosing the error")
	}
	if checker.calls != 3 || served != 1 {
		t.Fatalf("revocation checks = %d, served = %d", checker.calls, served)
	}
	if got := request(nil).Code; got != http.StatusForbidden || checker.calls != 3 {
		t.Fatal("request without verified TLS client reached revocation store")
	}
	client.NotAfter = now.Add(-time.Second)
	if got := request(connection).Code; got != http.StatusForbidden || checker.calls != 3 {
		t.Fatal("expired TLS client reached revocation store")
	}
}

func TestStrictClientAuthRejectsLoadedSCEPOnHTTP(t *testing.T) {
	loadedService := &scep.Authority{}
	for _, candidate := range []struct {
		name    string
		config  config.Config
		service *scep.Authority
		refused bool
	}{
		{"strict with loaded SCEP", config.Config{RequireClientCertificate: true, InsecureAddress: "127.0.0.1:8080"}, loadedService, true},
		{"strict without HTTP", config.Config{RequireClientCertificate: true}, loadedService, false},
		{"strict without SCEP", config.Config{RequireClientCertificate: true, InsecureAddress: "127.0.0.1:8080"}, nil, false},
		{"ordinary CA", config.Config{InsecureAddress: "127.0.0.1:8080"}, loadedService, false},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			err := validateStrictSCEPHTTP(&candidate.config, candidate.service)
			if (err != nil) != candidate.refused {
				t.Fatalf("loaded SCEP service refusal = %v, want refusal = %t", err, candidate.refused)
			}
		})
	}
}

func TestStrictClientAuthRejectsMTCRoleBeforeInitialization(t *testing.T) {
	for _, injected := range []bool{false, true} {
		cfg := staticMTCRoleConfig()
		cfg.Address = "127.0.0.1:9000"
		cfg.ACMEAddress = "127.0.0.1:9001"
		cfg.ACMEPublicURL = "https://ca.example.test:9001"
		cfg.RequireClientCertificate = true
		var opts []Option
		if injected {
			opts = append(opts, WithTLSConfig(&tls.Config{}))
		}
		if _, err := New(cfg, opts...); err == nil || !strings.Contains(err.Error(), "MTC authority") {
			t.Fatalf("injected=%t: strict MTC role was not refused: %v", injected, err)
		}
	}
}

func TestStrictClientAuthRejectsIncompatibleOptionsBeforeInitialization(t *testing.T) {
	for name, candidate := range map[string]struct {
		cfg  *config.Config
		opts []Option
	}{
		"injected TLS": {
			cfg:  &config.Config{RequireClientCertificate: true},
			opts: []Option{WithTLSConfig(&tls.Config{})},
		},
		"no revocation database": {
			cfg: &config.Config{RequireClientCertificate: true},
		},
		"clear SCEP listener": {
			cfg: &config.Config{
				RequireClientCertificate: true,
				InsecureAddress:          "127.0.0.1:8080",
				DB:                       &db.Config{},
				AuthorityConfig: &config.AuthConfig{
					Provisioners: provisioner.List{&provisioner.SCEP{}},
				},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate.cfg.Address = "127.0.0.1:9000"
			candidate.cfg.ACMEAddress = "127.0.0.1:9001"
			candidate.cfg.ACMEPublicURL = "https://ca.example.test:9001"
			if _, err := New(candidate.cfg, candidate.opts...); err == nil ||
				!strings.Contains(err.Error(), "strict HTTPS client authentication") {
				t.Fatalf("incompatible strict configuration accepted: %v", err)
			}
		})
	}
}
