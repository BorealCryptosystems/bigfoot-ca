// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type mtcCLIProbe struct {
	mu                                      sync.Mutex
	gate                                    *mtcNonceGate
	drop                                    string
	lost                                    int
	requests, orders, finalizes, challenges int
	revocations                             [][32]byte
}

func (p *mtcCLIProbe) observe(t *testing.T, handler http.Handler, peer []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, peer) {
			t.Error("unexpected ACME service identity")
			http.Error(w, "unexpected peer", http.StatusForbidden)
			return
		}
		p.mu.Lock()
		p.requests++
		if p.gate != nil && strings.HasSuffix(r.URL.Path, "/new-nonce") {
			gate := p.gate
			p.gate = nil
			p.mu.Unlock()
			close(gate.reached)
			select {
			case <-r.Context().Done():
			case <-gate.release:
			}
			return
		}
		if r.Method == http.MethodPost {
			switch {
			case strings.HasSuffix(r.URL.Path, "/revoke-cert"):
				body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				if err != nil || r.Body.Close() != nil {
					t.Error("cannot inspect signed POST")
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var jws struct{ Payload string }
				if json.Unmarshal(body, &jws) != nil {
					t.Error("invalid signed POST")
				}
				payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
				var req struct {
					Certificate string
					Reason      int
				}
				if err != nil || json.Unmarshal(payload, &req) != nil || req.Reason != 1 {
					t.Error("wrong revocation reason or payload")
				}
				der, err := base64.RawURLEncoding.DecodeString(req.Certificate)
				if err != nil {
					t.Error("invalid certificate encoding")
				}
				p.revocations = append(p.revocations, sha256.Sum256(der))
			case strings.HasSuffix(r.URL.Path, "/new-order"):
				p.orders++
			case strings.HasSuffix(r.URL.Path, "/finalize"):
				p.finalizes++
			case strings.Contains(r.URL.Path, "/challenge/") && r.ContentLength > 0:
				p.challenges++
			}
		}
		drop := p.drop != "" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, p.drop)
		if drop {
			p.drop = ""
		}
		p.mu.Unlock()
		if drop {
			p.loseResponse(t, handler, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func (p *mtcCLIProbe) requestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests
}

func (p *mtcCLIProbe) check(t *testing.T, expected ...[]byte) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.revocations) != len(expected) {
		t.Fatalf("observed %d revocation requests, expected %d", len(p.revocations), len(expected))
	}
	for i, der := range expected {
		if p.revocations[i] != sha256.Sum256(der) {
			t.Fatalf("revocation %d changed the DER", i)
		}
	}
}

type mtcCLIInvocation struct {
	binary, dir string
	secrets     [][]byte
}

func (cli mtcCLIInvocation) file(t *testing.T, name string, raw []byte) string {
	t.Helper()
	file := filepath.Join(cli.dir, name)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func (cli mtcCLIInvocation) execute(t *testing.T, want string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), cli.binary, append([]string{"certificate"}, args...)...)
	cmd.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(cli.dir, "profile"))
	out, err := cmd.CombinedOutput()
	for _, secret := range cli.secrets {
		if len(secret) > 0 && bytes.Contains(out, secret) {
			t.Fatal("key material in CLI output")
		}
	}
	if bytes.Contains(out, []byte("flag redefined")) || bytes.Contains(out, []byte("panic:")) {
		t.Fatal("CLI command or flag registration failure")
	}
	if bytes.Contains(out, []byte("PRIVATE KEY")) || bytes.Contains(out, []byte("eyJhbGci")) {
		t.Fatal("sensitive output")
	}
	if want == "" && err != nil {
		t.Fatalf("%s failed: %v", args[0], err)
	}
	if want != "" && (err == nil || want != "failure" && !bytes.Contains(out, []byte(want))) {
		t.Fatalf("%s expected refusal %q: %v", args[0], want, err)
	}
}

func TestMTCRevocationCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		binary = os.Getenv("BIGFOOT_MTC_CLI_BIN")
	}
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	t.Setenv("BIGFOOT_MTC_CLI_BIN", binary)
	for _, mode := range []string{"immediate", "deferred", "publication-failure", "lost-response"} {
		t.Run(mode, func(t *testing.T) {
			runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
				cfg.MTC.Lifecycle = nil
				cfg.MTC.MaxCRLEntries = 8
				if mode == "publication-failure" {
					cfg.MTC.MaxCRLEntries = 1
				}
				cfg.CRL = &config.CRLConfig{Enabled: true, GenerateOnRevoke: mode != "deferred", CacheDuration: &provisioner.Duration{Duration: 5 * time.Minute}}
			}, func(t *testing.T, instance *CA, err error, cfg *config.Config, internal mtcOptions, listeners []net.Listener) {
				if err != nil {
					t.Fatal(err)
				}
				exerciseRevocationCLI(t, binary, mode, instance, cfg, internal, listeners)
			})
		})
	}
}

func exerciseRevocationCLI(t *testing.T, binary, mode string, instance *CA, cfg *config.Config, internal mtcOptions, listeners []net.Listener) {
	t.Helper()
	cli := mtcCLIInvocation{binary: binary, dir: t.TempDir()}
	root, rootKey := mtcTestRoot(t)
	service := mtcTestTLSIdentity(t, root, rootKey, 200, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	serviceRoots := x509.NewCertPool()
	serviceRoots.AddCert(root)
	instance.acmeSrv.TLSConfig.ClientCAs = serviceRoots
	instance.acmeSrv.TLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
	probe := new(mtcCLIProbe)
	instance.acmeSrv.Handler = probe.observe(t, instance.acmeSrv.Handler, service.Certificate[0])
	// This valid but unbound default identity is trusted by the HTTPS server.
	// Even requests without explicit flags must never send it.
	ambient := mtcTestTLSIdentity(t, root, rootKey, 201, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	ambientKey, err := pemutil.Serialize(ambient.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ambientConfig, err := json.Marshal(map[string]string{
		"type": "mTLS",
		"crt":  cli.file(t, "ambient.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ambient.Certificate[0]})),
		"key":  cli.file(t, "ambient.key", pem.EncodeToMemory(ambientKey)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cli.dir, "profile", "config"), 0700); err != nil {
		t.Fatal(err)
	}
	cli.file(t, filepath.Join("profile", "config", "identity.json"), ambientConfig)

	pass := make([]byte, 32)
	if _, err := rand.Read(pass); err != nil {
		t.Fatal(err)
	}
	secret := []byte(hex.EncodeToString(pass))
	defer clear(secret)
	block, err := pemutil.Serialize(service.PrivateKey, pemutil.WithPassword(secret))
	if err != nil {
		t.Fatal(err)
	}
	serviceCert := cli.file(t, "service.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate[0]}))
	serviceKey := cli.file(t, "service.key", pem.EncodeToMemory(block))
	cli.secrets = append(cli.secrets, secret)
	// Use the fixture's encrypted service credential. The distribution reader
	// has a different key and a disjoint trust anchor.
	password := cli.file(t, "transport.pass", secret)
	serviceFlags := []string{"--client-cert", serviceCert, "--client-key", serviceKey, "--client-key-password-file", password}
	challengeAddress := prepareMTCChallengeListener(t, instance)
	workers := make(chan error, 1)
	acmeDone := make(chan error, 1)
	distributionDone := make(chan error, 1)
	go func() { workers <- instance.mtc.run(context.Background()) }()
	go func() { acmeDone <- instance.acmeSrv.Serve(listeners[1]) }()
	go func() { distributionDone <- instance.mtcDistributionSrv.Serve(listeners[2]) }()
	deadline := time.Now().Add(10 * time.Second)
	for !instance.mtc.gate.available() {
		if time.Now().After(deadline) {
			t.Fatal("MTC issuer not available")
		}
		time.Sleep(10 * time.Millisecond)
	}
	base := cfg.ACMEPublicURL + "/acme/mtc-test"
	directory := base + "/directory"
	if mode == "lost-response" {
		// Both discovery prefixes must return the same canonical resource URLs.
		directory = cfg.ACMEPublicURL + "/2.0/acme/mtc-test/directory"
	}
	newClient := func() (*ACMEClient, string) {
		client, err := NewACMEClient(directory, nil, WithRootFile(cfg.MTC.TransportRoot), WithNoDefaultIdentity(), WithTransportIdentity(directory, service))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(client.Key)
		if err != nil {
			t.Fatal(err)
		}
		cli.secrets = append(cli.secrets, data)
		t.Cleanup(func() { clear(data) })
		return client, cli.file(t, filepath.Base(client.AccountURL())+".jwk", data)
	}
	client, account := newClient()
	foreign, otherKey := newClient()
	// Isolate the two revocations with ready orders. A third issuance below
	// exercises the entire HTTP-01 path separately and must remain unaffected.
	first := issueRevocationPair(t, instance, client, base)
	second := issueRevocationPair(t, instance, client, base)
	trust := internal.Runtime.Trust
	trust.Now = time.Now().UTC()
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	policyFile := cli.file(t, "policy.json", policy)
	state, anchor := filepath.Join(cli.dir, "policy.db"), filepath.Join(cli.dir, "anchor.db")
	digest := sha256.Sum256(policy)
	cli.execute(t, "", "bootstrap-mtc-trust", policyFile, state, anchor, "--policy-version", "1", "--policy-sha256", hex.EncodeToString(digest[:]))
	_, port, err := net.SplitHostPort(listeners[2].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	relativeFlags := []string{"--representation", "landmark-relative", "--trust-state-config", state, "--trust-state-anchor", anchor,
		"--distribution-url", "https://localhost:" + port, "--distribution-root", cfg.MTC.TransportRoot,
		"--distribution-client-cert", cfg.MTC.GuardClientCert, "--distribution-client-key", filepath.Join(filepath.Dir(cfg.MTC.GuardClientKey), "unencrypted-client.key"),
		"--distribution-timeout", "10s", "--max-checkpoint-age", "1h", "--max-future-skew", "1m", "--max-checkpoint-bytes", "65536", "--max-landmark-bytes", "65536", "--max-active-landmarks", "8", "--max-tile-requests", "32"}
	var third *x509.Certificate
	if mode == "immediate" || mode == "lost-response" {
		third = exerciseMTCStrictEnrollment(t, cli, challengeAddress, client, account, cfg, instance, trust, serviceFlags, probe, mode == "lost-response")
	}
	note, err := internal.Runtime.Mirror.(caTestMirror).replica.CheckpointNote()
	if err != nil {
		t.Fatal(err)
	}
	first.subtree = revocationSubtree(t, instance, first, trust, note)
	second.subtree = revocationSubtree(t, instance, second, trust, note)
	check := func(pair mtcRevocationPair, revoked, published bool) {
		t.Helper()
		for _, leaf := range []*x509.Certificate{pair.standalone, pair.relative} {
			found, err := instance.auth.IsRevoked(leaf.SerialNumber.String())
			if err != nil || found != revoked {
				t.Fatalf("revocation persistence: got %v, want %v (%v)", found, revoked, err)
			}
		}
		checkRevocationCRL(t, instance, trust, pair, published)
		if third != nil {
			found, err := instance.auth.IsRevoked(third.SerialNumber.String())
			if err != nil || found {
				t.Fatal("independent issuance affected")
			}
		}
	}
	firstPath := cli.file(t, "first.der", first.standalone.Raw)
	secondPath := cli.file(t, "second.der", second.relative.Raw)
	args := func(c *ACMEClient, key, leaf, policy string, extra ...string) []string {
		return append([]string{"revoke-mtc", directory, c.AccountURL(), key, leaf, "--trust-policy", policy, "--root", cfg.MTC.TransportRoot, "--reason", "1"}, extra...)
	}
	check(first, false, false)
	check(second, false, false)
	if mode == "immediate" {
		exerciseOfflineMTC(t, cli, instance, trust, first)
		probe.cancelBeforePOST(t, client, first.standalone.Raw)
		start := probe.requestCount()
		for _, invalid := range [][]string{
			{"--trust-state-config=" + state}, {"--trust-state-anchor=" + anchor},
			{"--trust-state-config="}, {"--trust-state-anchor="}, {"--distribution-timeout="},
			{"--distribution-timeout=not-a-duration"}, {"--distribution-timeout=300s"},
			{"--max-checkpoint-age=1h"}, {"--max-future-skew=1m"},
			{"--max-checkpoint-bytes=65536"}, {"--max-landmark-bytes=65536"},
			{"--max-active-landmarks=8"}, {"--max-tile-requests=32"}, {"--max-entry-bundle-bytes=10000"},
			{"--distribution-url="}, {"--distribution-root="}, {"--distribution-client-cert="}, {"--distribution-client-key="},
			{"--trust-state-config=" + state, "--trust-state-anchor=" + anchor, "--distribution-timeout=not-a-duration"},
		} {
			invalidFlags := append(serviceFlags[:len(serviceFlags):len(serviceFlags)], invalid...)
			option, _, _ := strings.Cut(invalid[0], "=")
			cli.execute(t, option+":", args(client, account, firstPath, policyFile, invalidFlags...)...)
			if probe.requestCount() != start {
				t.Fatalf("unexpected ACME request on invalid %s", option)
			}
			probe.check(t)
			check(first, false, false)
		}
		extra := append(relativeFlags[:len(relativeFlags):len(relativeFlags)], serviceFlags...)
		extra = append(extra, "--max-entry-bundle-bytes=1")
		cli.execute(t, "--max-entry-bundle-bytes:", args(client, account, secondPath, policyFile, extra...)...)
		if probe.requestCount() != start {
			t.Fatal("unexpected ACME request on public-only entry limit")
		}
		check(second, false, false)
		for _, representation := range []string{"standalone", "landmark-relative"} {
			for _, flag := range []string{"--distribution-url", "--distribution-root", "--distribution-client-cert", "--distribution-client-key"} {
				flags := append(serviceFlags[:len(serviceFlags):len(serviceFlags)], "--public", "--representation="+representation, flag+"=unused")
				cli.execute(t, flag+":", args(client, account, firstPath, policyFile, flags...)...)
				if probe.requestCount() != start {
					t.Fatalf("unexpected ACME request for public %s and %s", representation, flag)
				}
				probe.check(t)
				check(first, false, false)
			}
		}
		cli.execute(t, "private distribution options", args(client, account, secondPath, policyFile, append(relativeFlags, "--public")...)...)
		cli.execute(t, "failure", args(client, account, secondPath, policyFile, serviceFlags...)...)
		cli.execute(t, "failure", args(client, account, firstPath, policyFile)...)
		cli.execute(t, "failure", args(client, account, firstPath, policyFile, "--client-cert", serviceCert, "--client-key", cfg.MTC.GuardClientKey, "--client-key-password-file", password)...)
		altered := bytes.Clone(second.relative.Raw)
		altered[len(altered)-1] ^= 1
		cli.execute(t, "failure", args(client, account, cli.file(t, "altered.der", altered), policyFile, append(relativeFlags, serviceFlags...)...)...)
		cli.execute(t, "failure", args(client, account, secondPath, policyFile, append(serviceFlags, "--representation", "landmark-relative")...)...)
		wrong := trust
		wrong.LogNumber++
		bad, err := transport.EncodeTrustPolicy(wrong, nil)
		if err != nil {
			t.Fatal(err)
		}
		cli.execute(t, "failure", args(client, account, secondPath, cli.file(t, "wrong.json", bad), append(relativeFlags, serviceFlags...)...)...)
		probe.check(t)
		cli.execute(t, "not authorized", args(foreign, otherKey, secondPath, policyFile, append(relativeFlags, serviceFlags...)...)...)
		probe.check(t, second.relative.Raw)
		check(second, false, false)
	}
	var expected [][]byte
	if mode == "immediate" {
		expected = append(expected, second.relative.Raw)
	}
	firstResult := ""
	if mode == "lost-response" {
		probe.interruptNextResponse("/revoke-cert")
		firstResult = "revocation outcome unknown"
	}
	cli.execute(t, firstResult, args(client, account, firstPath, policyFile, serviceFlags...)...)
	expected = append(expected, first.standalone.Raw)
	probe.check(t, expected...)
	check(first, true, mode != "deferred")
	check(second, false, false)
	want := ""
	if mode == "publication-failure" {
		want = "revocation recorded but CRL publication failed"
	}
	cli.execute(t, want, args(client, account, secondPath, policyFile, append(relativeFlags, serviceFlags...)...)...)
	expected = append(expected, second.relative.Raw)
	probe.check(t, expected...)
	check(first, true, mode != "deferred")
	check(second, true, mode == "immediate" || mode == "lost-response")
	cli.execute(t, "already revoked", args(client, account, secondPath, policyFile, append(relativeFlags, serviceFlags...)...)...)
	expected = append(expected, second.relative.Raw)
	probe.check(t, expected...)
	if mode == "deferred" {
		if err := instance.mtc.crlRefresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		check(first, true, true)
		check(second, true, true)
	}
	tlsConfig := instance.acmeSrv.TLSConfig.Clone()
	if err := instance.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := <-workers; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(<-acmeDone, http.ErrServerClosed) || !errors.Is(<-distributionDone, http.ErrServerClosed) {
		t.Fatal("unexpected listener shutdown")
	}
	// Restore publication capacity without issuing or submitting another request.
	cfg.MTC.MaxCRLEntries = 8
	instance, err = New(cfg, WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: tlsConfig.Certificates}))
	if err != nil {
		t.Fatal(err)
	}
	// A newly constructed service has not yet verified its checkpoint. Start
	// the real workers and wait for their readiness before requesting refresh.
	restartContext, cancelRestart := context.WithCancel(context.Background())
	restarted := make(chan error, 1)
	go func() { restarted <- instance.mtc.run(restartContext) }()
	defer func() {
		cancelRestart()
		if err := instance.Stop(); err != nil {
			t.Error(err)
		}
		if err := <-restarted; err != nil {
			t.Error(err)
		}
	}()
	deadline = time.Now().Add(10 * time.Second)
	for !instance.mtc.gate.available() {
		if time.Now().After(deadline) {
			t.Fatal("restarted MTC issuer not available")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if mode == "publication-failure" {
		if err := instance.mtc.crlRefresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range []mtcRevocationPair{first, second} {
		match, err := instance.mtc.gate.issuer.MatchesCompletedRelative(t.Context(), pair.requestID, pair.standalone.Raw, pair.relative.Raw)
		if err != nil || !match {
			t.Fatal("missing historical representation after restart")
		}
		check(pair, true, true)
	}
	probe.check(t, expected...)
	if mode == "lost-response" {
		probe.mu.Lock()
		lost := probe.lost
		probe.mu.Unlock()
		if lost != 2 {
			t.Fatalf("lost %d successful responses, expected one finalization and one revocation", lost)
		}
	}
	t.Logf("preauthorized pairs=2 durable revocations=2 signed revocation requests=%d repeated=1", len(expected))
}

func exerciseMTCStrictEnrollment(t *testing.T, cli mtcCLIInvocation, address string, client *ACMEClient, account string, cfg *config.Config, instance *CA,
	trust certificate.Trust, flags []string, probe *mtcCLIProbe, lose bool) *x509.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	csrPath := cli.file(t, "enroll.csr", csrDER)
	receipt := filepath.Join(cli.dir, "receipt.json")
	args := []string{"issue-mtc", client.dirLoc, account, csrPath, receipt, "--root", cfg.MTC.TransportRoot, "--http-listen", address}
	cli.execute(t, "failure", args...)
	wrong := append([]string{}, args...)
	wrong[6] = cfg.Root[0]
	cli.execute(t, "failure", append(wrong, flags...)...)
	want := ""
	if lose {
		probe.interruptNextResponse("/finalize")
		want = "outcome is unknown"
	}
	cli.execute(t, want, append(args, flags...)...)
	before, err := os.ReadFile(receipt)
	if err != nil {
		t.Fatal(err)
	}
	cli.execute(t, "failure", append(args, flags...)...)
	current, err := os.ReadFile(receipt)
	if err != nil || !bytes.Equal(before, current) {
		t.Fatal("receipt changed")
	}
	var ref struct{ DirectoryURL, AccountURL, OrderURL string }
	if json.Unmarshal(before, &ref) != nil || ref.AccountURL != client.AccountURL() || ref.DirectoryURL != client.dirLoc || ref.OrderURL == "" {
		t.Fatal("unbound recovery reference")
	}
	db := acme.MustDatabaseFromContext(instance.srv.BaseContext(nil))
	deadline := time.Now().Add(10 * time.Second)
	var issued *x509.Certificate
	for {
		order, err := db.GetOrder(t.Context(), path.Base(ref.OrderURL))
		if err != nil {
			t.Fatal(err)
		}
		if order.Status == acme.StatusValid {
			persisted, err := db.GetCertificate(t.Context(), order.CertificateID)
			if err != nil || persisted.Leaf == nil || !bytes.Equal(persisted.Leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
				t.Fatal("wrong issuance or key")
			}
			issued = persisted.Leaf
			break
		}
		if time.Now().After(deadline) || order.Status == acme.StatusInvalid {
			t.Fatal("HTTP-01 order not valid")
		}
		time.Sleep(25 * time.Millisecond)
	}
	root, err := pemutil.ReadCertificate(cfg.Root[0])
	if err != nil {
		t.Fatal(err)
	}
	trust.Mode = certificate.TrustPKIX
	trust.Purpose = x509.ExtKeyUsageServerAuth
	trust.DNSName = "127.0.0.1"
	trust.CACertificateDER = instance.mtc.gate.MTCIssuerDER()
	trust.Roots = x509.NewCertPool()
	trust.Roots.AddCert(root)
	trust.MaxChainCertificates = 3
	trust.MaxChainBytes = 256 << 10
	trust.MaxNameWork = 10000
	trust.MaxPolicyWork = 10000
	trust.Now = time.Now().UTC()
	policy, err := transport.EncodeTrustPolicy(trust, [][]byte{root.Raw})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(cli.dir, "retrieved.pem")
	read := []string{"retrieve-mtc", client.dirLoc, client.AccountURL(), account, ref.OrderURL, target, "--root", cfg.MTC.TransportRoot, "--trust-policy", cli.file(t, "retrieval.json", policy)}
	cli.execute(t, "failure", read...)
	cli.execute(t, "", append(read, flags...)...)
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	_, rest := pem.Decode(raw)
	leaf, _ := pem.Decode(rest)
	if leaf == nil || !bytes.Equal(leaf.Bytes, issued.Raw) {
		t.Fatal("recovered DER differs from authenticated order")
	}
	cli.execute(t, "failure", append(read, flags...)...)
	restored, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(raw, restored) {
		t.Fatal("existing certificate overwritten")
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.orders != 1 || probe.finalizes != 3 || probe.challenges == 0 {
		t.Fatalf("orders=%d finalizes=%d challenge calls=%d", probe.orders, probe.finalizes, probe.challenges)
	}
	t.Log("one complete HTTP-01 enrollment; two distinct preauthorized controls")
	return issued
}
