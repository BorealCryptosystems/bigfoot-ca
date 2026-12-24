//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	caapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func buildCompositeCLI(t *testing.T, dir string) string {
	t.Helper()
	if selected := os.Getenv("BIGFOOT_CLI_BIN"); selected != "" {
		if !filepath.IsAbs(selected) {
			t.Fatal("BIGFOOT_CLI_BIN must be absolute")
		}
		return selected
	}
	binary := filepath.Join(dir, "bigfoot")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	args := []string{"build", "-o", binary}
	if composite.MLDSA65BrainpoolP256.Available() {
		args = append(args, "-tags", "bigfoot_openssl")
	}
	build := exec.CommandContext(t.Context(), "go", append(args, "./cmd/bigfoot")...)
	build.Dir = filepath.Join("..", "..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bigfoot: %v: %s", err, output)
	}
	return binary
}

func runCompositeCLI(t *testing.T, binary, dir string) func(...string) error {
	t.Helper()
	return func(args ...string) error {
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"ca"}, args...)...)
		cmd.Env = isolatedStepEnvironment(dir)
		// A rejected command may print input or token material. Never record
		// the arguments or process output, including on negative paths.
		output, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("bigfoot ca %s: %w", args[0], err)
		}
		if args[0] == "health" && strings.TrimSpace(string(output)) != "ok" {
			return fmt.Errorf("unexpected health result")
		}
		return nil
	}
}

// Observe only the TLS state of the connection that delivered the request.
// Keep neither request bodies nor dynamic ACME paths, headers or certificates.
type hybridObserver struct {
	policy config.ListenerTLS
	client *x509.Certificate
	mu     sync.Mutex
	seen   map[string]string
}

func newHybridObserver(t *testing.T, group string, client *x509.Certificate) *hybridObserver {
	t.Helper()
	cfg := config.Config{
		RequireClientCertificate: client != nil,
		TLS: &config.TLSOptions{
			MinVersion:      1.3,
			MaxVersion:      1.3,
			SupportedGroups: []string{group},
		},
	}
	policy, err := cfg.ResolveListenerTLS()
	if err != nil || len(policy.SupportedGroups) != 1 {
		t.Fatalf("resolve hybrid policy: %v", err)
	}
	return &hybridObserver{policy: policy, client: client, seen: make(map[string]string)}
}

func (o *hybridObserver) configure(server *httptest.Server) {
	server.TLS.MinVersion = tls.VersionTLS13
	server.TLS.CurvePreferences = o.policy.SupportedGroups
	server.TLS.ClientAuth = o.policy.ClientAuth
	if o.client != nil {
		server.TLS.ClientCAs = x509.NewCertPool()
		server.TLS.ClientCAs.AddCert(o.client)
	}
	next := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := r.TLS
		if state == nil || !state.HandshakeComplete || state.DidResume ||
			state.Version != tls.VersionTLS13 || state.CurveID != o.policy.SupportedGroups[0] {
			http.Error(w, "wrong TLS state", http.StatusForbidden)
			return
		}
		if o.client != nil && (len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!bytes.Equal(o.client.Raw, state.PeerCertificates[0].Raw)) {
			http.Error(w, "wrong TLS peer", http.StatusForbidden)
			return
		}
		switch path := r.URL.Path; path {
		case "/health", "/sign", "/renew", "/rekey", "/acme/test/directory":
			o.mu.Lock()
			o.seen[path] = fmt.Sprintf("version=%x group=%s suite=%s resumed=%t verifiedClient=%t",
				state.Version, state.CurveID, tls.CipherSuiteName(state.CipherSuite), state.DidResume, len(state.VerifiedChains) > 0)
			o.mu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

func (o *hybridObserver) check(t *testing.T, path string) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen[path] == "" {
		t.Fatalf("no authenticated connection observed for %s", path)
	}
	t.Log(path, o.seen[path])
	delete(o.seen, path)
}

func verifyHybridHealth(t *testing.T, main *httptest.Server, invoke func(...string) error, root string) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	clientPath, keyPath := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		t.Run(group, func(t *testing.T) {
			observer := newHybridObserver(t, group, client)
			router := http.NewServeMux()
			router.HandleFunc("/health", caapi.Health)
			server := httptest.NewUnstartedServer(router)
			server.TLS = &tls.Config{Certificates: main.TLS.Certificates}
			observer.configure(server)
			server.StartTLS()
			defer server.Close()
			args := []string{"health", "--ca-url=" + server.URL, "--root=" + root}
			if invoke(args...) == nil {
				t.Fatal("mTLS accepted missing client identity")
			}
			args = append(args, "--client-cert="+clientPath, "--client-key="+keyPath)
			if err := invoke(args...); err != nil {
				t.Fatal(err)
			}
			observer.check(t, "/health")
			identity, err := tls.LoadX509KeyPair(clientPath, keyPath)
			if err != nil {
				t.Fatal(err)
			}
			sdk, err := casdk.NewClient(server.URL, casdk.WithRootFile(root), casdk.WithCertificate(identity))
			if err != nil {
				t.Fatal(err)
			}
			// Read the connection used by this exact SDK request, including
			// when the transport obtains an already open connection.
			state := make(chan tls.ConnectionState, 1)
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				if conn, ok := info.Conn.(*tls.Conn); ok {
					select {
					case state <- conn.ConnectionState():
					default:
					}
				}
			}}
			health, err := sdk.HealthWithContext(httptrace.WithClientTrace(t.Context(), trace))
			if err != nil || health.Status != "ok" {
				t.Fatalf("health request failed: %v", err)
			}
			select {
			case negotiated := <-state:
				if !negotiated.HandshakeComplete || negotiated.Version != tls.VersionTLS13 ||
					negotiated.CurveID != observer.policy.SupportedGroups[0] ||
					len(negotiated.VerifiedChains) == 0 || len(negotiated.PeerCertificates) == 0 ||
					!bytes.Equal(negotiated.PeerCertificates[0].Raw, server.Certificate().Raw) {
					t.Fatal("unexpected TLS state at the client")
				}
				t.Logf("client /health TLS=%x group=%s verified=true", negotiated.Version, negotiated.CurveID)
			default:
				t.Fatal("no client TLS state for /health")
			}
			args[2] = "--root=" + clientPath
			if invoke(args...) == nil {
				t.Fatal("untrusted TLS server accepted")
			}
		})
	}
}
