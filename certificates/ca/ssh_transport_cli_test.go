// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/templates"
)

// Observe the actual CA listener without terminating TLS or replacing a
// handler. Check all requests, including provisioner and trust discovery.
func exerciseStrictSSH(t *testing.T, cli, dir, path, root, pw string, transport *tls.Config, service []string) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	password, err := os.ReadFile(pw)
	check(err)
	cfg, err := config.LoadConfiguration(path)
	check(err)
	// In-process context selection is cached across tests. Bind this CA's
	// generated templates to its own home instead of the preceding fixture.
	if cfg.Templates == nil || cfg.Templates.SSH == nil {
		t.Fatal("missing initialized SSH templates")
	}
	for _, group := range [][]templates.Template{cfg.Templates.SSH.User, cfg.Templates.SSH.Host} {
		for i := range group {
			file := group[i].TemplatePath
			if file != "" && !filepath.IsAbs(file) {
				if !filepath.IsLocal(file) {
					t.Fatal("nonlocal generated template")
				}
				group[i].TemplatePath = filepath.Join(dir, "home", file)
			}
		}
	}
	authority, err := New(cfg, WithConfigFile(path), WithPassword(password))
	check(err)
	ln, err := net.Listen("tcp4", cfg.Address)
	if err != nil {
		check(authority.Stop())
		t.Fatal(err)
	}
	origin := "https://" + cfg.Address
	identity := transport.Certificates[0]
	var mu sync.Mutex
	requests := make(map[string]int)
	handler := authority.srv.Handler
	authority.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 ||
			!r.TLS.VerifiedChains[0][0].Equal(identity.Leaf) {
			t.Error("request did not present the verified service certificate")
		}
		if r.URL.Path == "/ssh/check-host" {
			const limit = 64 << 10
			body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
			var message struct{ Token string }
			if err != nil || len(body) > limit || json.Unmarshal(body, &message) != nil || message.Token != "" {
				t.Error("unexpected SSH host query or ambient proof")
			}
			if err := r.Body.Close(); err != nil {
				t.Error("cannot close inspected request")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		mu.Lock()
		requests[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		handler.ServeHTTP(w, r)
	})
	done := make(chan error, 1)
	go func() { done <- authority.srv.Serve(ln) }()
	defer func() {
		check(authority.Stop())
		if err := <-done; err != nil && err != http.ErrServerClosed {
			t.Errorf("listener shutdown: %v", err)
		}
	}()
	select {
	case <-authority.srv.ServeReady():
	case err := <-done:
		done <- err
		t.Fatalf("listener startup: %v", err)
	}
	pathIn := func(name string) string { return filepath.Join(dir, name) }
	// The issued bundles also contain the trusted intermediate. Keep only
	// an unrelated end entity for this negative trust test.
	wrongAnchor := pathIn("wrong-anchor.pem")
	check(os.WriteFile(wrongAnchor, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Leaf.Raw}), 0600))
	for _, tc := range []struct {
		name     string
		anchor   string
		identity []string
	}{
		{"absent", root, nil},
		{"certificate only", root, []string{"--client-cert=" + pathIn("service.crt")}},
		{"mismatched key", root, []string{"--client-cert=" + pathIn("service.crt"), "--client-key=" + pathIn("admin.key"), "--client-key-password-file=" + pw}},
		{"wrong anchor", wrongAnchor, service},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := slices.Concat([]string{"ssh", "hosts", "--ca-url=" + origin, "--root=" + tc.anchor}, tc.identity)
			if out, err := exec.CommandContext(t.Context(), cli, args...).Output(); err == nil || len(out) != 0 {
				t.Fatal("invalid transport returned an inventory")
			}
		})
	}
	mu.Lock()
	unexpected := len(requests)
	mu.Unlock()
	if unexpected != 0 {
		t.Fatal("invalid credentials reached an HTTP handler")
	}
	httpClient := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: transport.Clone()},
		CheckRedirect: rejectCARedirect,
	}
	defer httpClient.CloseIdleConnections()
	client, err := NewClient(origin, WithRootFile(root), WithNoDefaultIdentity(), WithTransportIdentity(origin, identity))
	check(err)
	verifySSHLifecycle(t, cli, dir, origin, root, pw, httpClient, client, service)
	if os.Getenv("BIGFOOT_TEST_SSH_AGENT") == "1" {
		t.Run("agent", func(t *testing.T) { verifySSHAgentIsolation(t, cli, origin, root, wrongAnchor, pw, service) })
	}
	t.Run("administration", func(t *testing.T) {
		verifyServiceAdministration(t, cli, dir, origin, root, pw, cfg.AuthorityConfig.AuthorityID, identity, service)
	})
	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"POST /ssh/sign", "POST /ssh/renew", "POST /ssh/rekey", "POST /ssh/revoke", "GET /ssh/hosts"} {
		if requests[path] == 0 {
			t.Errorf("missing authenticated operation %s", path)
		}
	}
}
