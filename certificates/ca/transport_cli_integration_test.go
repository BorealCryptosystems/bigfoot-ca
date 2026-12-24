// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wireapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// TestStrictTransportCLI starts an ordinary standalone authority, provisions
// two distinct credentials, then restarts the same store in strict mode.
func TestStrictTransportCLI(t *testing.T) {
	cli, server := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if cli == "" || server == "" {
		t.Skip("set BIGFOOT_CLI_BIN and BIGFOOT_CA_BIN")
	}
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BIGFOOTPATH", file("home"))
	t.Setenv("BIGFOOT_HEALTH_CLIENT_CERT", "")
	t.Setenv("BIGFOOT_HEALTH_CLIENT_KEY", "")
	pw := file("password")
	check(os.WriteFile(pw, []byte(rand.Text()), 0600))
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	second, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	addr, acme := first.Addr().String(), second.Addr().String()
	check(first.Close())
	check(second.Close())
	api := "https://" + addr
	directory := "https://" + acme + "/acme/acme/directory"
	run := func(success bool, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), cli, args...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if (err == nil) != success {
			// Report a controlled diagnostic category only. No command line, token,
			// private response or untrusted raw process output belongs in test logs.
			reason := "unexpected result"
			for _, category := range []string{"incompatible option", "signed subject", "cannot read", "cannot authenticate", "cannot decrypt", "unrecognized", "different", "too many", "requires", "incorrect", "not match", "not permit", "differs", "too few", "flag provided but not defined", "invalid pair", "invalid value", "unknown flag", "permission denied", "certificate required", "password", "bad certificate", "forbidden", "unauthorized", "connection refused", "not authorized", "unknown authority", "invalid token", "expected", "missing", "error reading", "cannot load", "error connecting", "not found", "unsupported", "already exists", "invalid", "required"} {
				if strings.Contains(strings.ToLower(stderr.String()), category) {
					reason = category
					break
				}
			}
			t.Fatalf("%s %s: %v (%s)", args[0], args[1], err, reason)
		}
		return out
	}
	run(true, administrationInitArgs("wire.local", "ca", "init", "--deployment-type=standalone", "--name=wire",
		"--dns=127.0.0.1", "--address="+addr, "--acme-address="+acme,
		"--acme-public-url=https://"+acme, "--provisioner=baseline",
		"--password-file="+pw, "--provisioner-password-file="+pw, "--ssh", "--acme")...)
	root := file("home/certs/root_ca.crt")
	cfgFile := file("home/config/ca.json")
	configureStatusTest(t, file("home"), api+"/1.0/crl", "wire.local")
	configureSSHBastion(t, cfgFile)
	roots, err := pemutil.ReadCertificateBundle(root)
	check(err)
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	get := func(conf *tls.Config, url string) (int, *tls.ConnectionState, []byte) {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: rejectCARedirect}).Get(url)
		if err != nil {
			return 0, nil, nil
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		check(err)
		return res.StatusCode, res.TLS, b
	}
	var serverLog bytes.Buffer
	var challengeAddress string
	serverArgs := []string{cfgFile, "--password-file=" + pw}
	if os.Getenv("BIGFOOT_LOOPBACK_HTTP01") == "1" {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		challengeAddress = listener.Addr().String()
		_, port, err := net.SplitHostPort(challengeAddress)
		check(err)
		check(listener.Close())
		serverArgs = append(serverArgs, "--acme-http-port="+port, "--insecure")
	}
	start := func() func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		cmd := exec.CommandContext(ctx, server, serverArgs...)
		cmd.Stdout, cmd.Stderr = &serverLog, &serverLog
		err := cmd.Start()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait(); close(done) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		// Same supervision window as the remote administration integration test.
		end := time.Now().Add(30 * time.Second)
		for time.Now().Before(end) {
			select {
			case e := <-done:
				t.Fatalf("CA exited during startup: %v", e)
			default:
			}
			if status, state, _ := get(cfg, api+"/health"); status == 200 {
				if state.DidResume {
					t.Fatal("old session ticket survived a service restart")
				}
				return stop
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("CA did not become ready")
		return nil
	}
	base := []string{"--ca-url=" + api, "--root=" + root}
	auth := []string{"--issuer=baseline", "--provisioner-password-file=" + pw}
	identity := func(cert, key string) []string {
		return []string{"--client-cert=" + file(cert), "--client-key=" + file(key), "--client-key-password-file=" + pw}
	}
	issue := func(subject, name string, credential []string) {
		t.Helper()
		run(true, slices.Concat([]string{"ca", "certificate", subject, file(name + ".crt"), file(name + ".key"), "--ca-root=" + root, "--password-file=" + pw}, base, auth, credential)...)
	}
	read := func(path string) []*x509.Certificate {
		t.Helper()
		chain, err := pemutil.ReadCertificateBundle(file(path))
		check(err)
		if len(chain) < 2 {
			t.Fatal("missing chain")
		}
		return chain
	}
	load := func(crt, key string) tls.Certificate {
		t.Helper()
		certs := read(crt)
		k, err := pemutil.Read(file(key), pemutil.WithPasswordFile(pw))
		check(err)
		pair := tls.Certificate{PrivateKey: k, Leaf: certs[0]}
		for _, c := range certs {
			pair.Certificate = append(pair.Certificate, c.Raw)
		}
		return pair
	}
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	stop := start()
	if status, state, _ := get(cfg, api+"/health"); status != 200 || !state.DidResume {
		t.Fatal("expected a resumed session before enforcing mTLS")
	}
	issue("wire.local", "admin", nil)
	issue("transport.local", "service", nil)
	stop()
	options, err := config.LoadConfiguration(cfgFile)
	check(err)
	options.RequireClientCertificate = true
	options.TLS.MinVersion = 1.3
	options.TLS.MaxVersion = 1.3
	options.TLS.SupportedGroups = []string{"SecP256r1MLKEM768"}
	options.CRL.GenerateOnRevoke = true
	check(options.Save(cfgFile))
	cfg.Certificates = []tls.Certificate{load("service.crt", "service.key")}
	t.Run("SSH", func(t *testing.T) {
		exerciseStrictSSH(t, cli, dir, cfgFile, root, pw, cfg, identity("service.crt", "service.key"))
	})
	stop = start()

	cfg.ClientSessionCache = nil
	badHost := cfg.Clone()
	badHost.ServerName = "other.invalid"
	if status, _, _ := get(badHost, api+"/health"); status != 0 {
		t.Fatal("accepted a different service identity")
	}
	service := identity("service.crt", "service.key")
	admin := identity("admin.crt", "admin.key")
	health := append([]string{"ca", "health"}, base...)
	run(false, health...)
	run(false, slices.Concat(health, identity("service.crt", "admin.key"))...)
	run(true, slices.Concat(health, service)...)
	run(true, slices.Concat(health, admin)...)
	replayed := false
	sdk, err := NewClient(api, WithRootFile(root), WithNoDefaultIdentity(), WithTransportIdentity(api, cfg.Certificates[0]), WithRetryFunc(func(int) bool {
		replayed = true
		return true
	}))
	check(err)
	// Use a valid TLS client without an authorization for this other serial.
	if _, err := sdk.RevokeWithContext(t.Context(), &wireapi.RevokeRequest{Serial: read("admin.crt")[0].SerialNumber.String(), Passive: true}, nil); err == nil || replayed {
		t.Fatal("unauthorized mutation accepted or retried")
	}
	run(true, slices.Concat(health, admin)...)
	for _, url := range []string{api + "/health", api + "/1.0/health", directory, "https://" + acme + "/2.0/acme/acme/directory"} {
		status, state, _ := get(cfg, url)
		if status != 200 || state.CurveID != tls.SecP256r1MLKEM768 {
			t.Fatalf("listener %s: %d", url, status)
		}
		denied := cfg.Clone()
		denied.Certificates = nil
		if code, _, _ := get(denied, url); code == 200 {
			t.Fatal("accepted missing credential")
		}
		denied = cfg.Clone()
		denied.CurvePreferences = []tls.CurveID{tls.X25519}
		if code, _, _ := get(denied, url); code != 0 {
			t.Fatal("accepted disjoint key exchange")
		}
	}
	// Route HTTP-01 to this test’s unprivileged loopback port.
	// Exercise it only on an explicitly isolated loopback network.
	var privateOrders [][]byte
	if os.Getenv("BIGFOOT_LOOPBACK_HTTP01") == "1" {
		for _, family := range []string{"EC", "OKP", "RSA"} {
			for i, endpoint := range []string{directory, "https://" + acme + "/2.0/acme/acme/directory"} {
				prefix := family + []string{"first", "second"}[i]
				accountPass := file(prefix + ".account-pass")
				subjectPass := file(prefix + ".subject-pass")
				check(os.WriteFile(accountPass, []byte(rand.Text()), 0600))
				check(os.WriteFile(subjectPass, []byte(rand.Text()), 0600))
				leaf, key, account := file(prefix+".pem"), file(prefix+".key"), file(prefix+".jwe")
				common := []string{"--acme=" + endpoint, "--root=" + root, "--ca-root=" + root, "--acme-account-file=" + account, "--acme-account-password-file=" + accountPass, "--kty=" + family, "--password-file=" + subjectPass}
				args := slices.Concat([]string{"ca", "certificate", "--standalone", "--http-listen=" + challengeAddress}, common, service, []string{"127.0.0.1", leaf, key})
				run(true, args...)
				reference := leaf + ".order"
				orderURL, err := os.ReadFile(reference)
				check(err)
				privateOrders = append(privateOrders, bytes.TrimSpace(orderURL))
				recovery := slices.Concat([]string{"ca", "acme", "order", "retrieve", "--order-file=" + reference}, common, service, []string{"127.0.0.1", leaf + ".copy", key})
				run(true, recovery...)
				t.Logf("strict mTLS prefix %d, family %s", i, family)
				secret, err := os.ReadFile(subjectPass)
				check(err)
				subjectKey, err := pemutil.Read(key, pemutil.WithPassword(secret))
				clear(secret)
				check(err)
				csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
					Subject:     pkix.Name{CommonName: "127.0.0.1"},
					IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
				}, subjectKey)
				check(err)
				check(os.WriteFile(leaf+".csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0600))
				for _, verb := range [][]string{{"ca", "certificate", "--retrieve-order"}, {"ca", "acme", "order", "retrieve"}} {
					args := slices.Concat(verb, recovery[4:])
					run(true, args...)
					inferred := slices.DeleteFunc(slices.Clone(args), func(arg string) bool {
						return strings.HasPrefix(arg, "--kty=")
					})
					run(true, inferred...)
					for _, variant := range [][]string{args, inferred} {
						proof := slices.DeleteFunc(slices.Clone(variant), func(arg string) bool {
							return strings.HasPrefix(arg, "--password-file=")
						})
						proof[len(proof)-1] = leaf + ".csr"
						proof[len(proof)-2] = leaf + ".from-csr"
						run(true, proof...)
						if !read(prefix + ".pem")[0].Equal(read(prefix + ".pem.from-csr")[0]) {
							t.Fatal("CSR recovery changed original certificate")
						}
					}
					wrong := slices.Clone(inferred)
					wrong[len(wrong)-2] = leaf + ".denied"
					run(false, append(wrong, "--kty=ML-DSA-44")...)
					if verb[1] == "certificate" {
						run(false, append(wrong, "--ca-url="+api)...)
					}
					run(false, append(wrong, "--kty=ECDSA-unknown")...)
					run(false, append(wrong, "--provisioner=another")...)
					if i == 1 {
						other := slices.Clone(wrong)
						other[len(other)-1] = file(family + "first.key")
						for idx, option := range other {
							if strings.HasPrefix(option, "--password-file=") {
								other[idx] = "--password-file=" + file(family+"first.subject-pass")
							}
						}
						run(false, other...)
						foreign := slices.Clone(wrong)
						foreign[len(verb)] = "--order-file=" + file(family+"first.pem.order")
						run(false, foreign...)
					}
					if family == "EC" {
						run(true, append(args, "--curve=P-256")...)
						run(false, append(wrong, "--curve=P-384")...)
					}
					if family == "RSA" {
						run(false, append(wrong, "--size=1024")...)
					}
					if _, err := os.Lstat(leaf + ".denied"); !os.IsNotExist(err) {
						t.Fatal("installed with incompatible recovery constraints")
					}
				}
				collision := slices.Clone(recovery)
				collision[len(collision)-2] = file("service.crt")
				collision = append(collision, "--order-json")
				cmd := exec.CommandContext(t.Context(), cli, collision...)
				raw, err := cmd.Output()
				var exit *exec.ExitError
				var result struct {
					Installed *bool
					Effect    string
					Serial    string
				}
				if !errors.As(err, &exit) || exit.ExitCode() != 5 || json.Unmarshal(raw, &result) != nil || result.Installed == nil || *result.Installed || result.Effect != "issued" || result.Serial != read(prefix + ".pem")[0].SerialNumber.String() {
					t.Fatal("verified issuance and conflicting local output not distinguished")
				}
				if !read("service.crt")[0].Equal(cfg.Certificates[0].Leaf) {
					t.Fatal("overwrote existing transport identity")
				}
				if !read(prefix + ".pem")[0].Equal(read(prefix + ".pem.copy")[0]) {
					t.Fatal("recovered another leaf")
				}
				run(true, slices.Concat([]string{"ca", "acme", "order", "show", "--acme=" + endpoint, "--root=" + root, "--acme-account-file=" + account, "--acme-account-password-file=" + accountPass, "--order-file=" + reference}, service)...)
			}
		}
	}
	issue("holder.local", "holder", service)
	old := read("holder.crt")[0]
	run(true, "certificate", "create", "peer.local", file("peer.csr"), file("peer.key"), "--csr", "--password-file="+pw)
	run(true, slices.Concat([]string{"ca", "sign", file("peer.csr"), file("peer.crt")}, base, auth, service)...)
	peer := read("peer.crt")[0]
	check(peer.VerifyHostname("peer.local"))
	peerPair := load("peer.crt", "peer.key")
	exchangeIssuedIdentities(t, pool, load("holder.crt", "holder.key"), peerPair, "peer.local", nil)
	exchangeIssuedIdentities(t, pool, peerPair, load("holder.crt", "holder.key"), "holder.local", nil)
	result := run(true, slices.Concat([]string{"ca", "admin", "list", "--admin-cert=" + file("admin.crt"), "--admin-key=" + file("admin.key"), "--admin-password-file=" + pw}, base, service)...)
	if !bytes.Contains(result, []byte("wire.local")) {
		t.Fatal("missing administrator")
	}
	renew := slices.Concat([]string{"ca", "renew", file("holder.crt"), file("holder.key"), "--out=" + file("renew.crt"), "--password-file=" + pw}, base, service)
	run(false, renew...)
	if _, err := os.Stat(file("renew.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("installed with wrong peer")
	}
	run(true, append(renew, "--mtls=false")...)
	renewed := read("renew.crt")[0]
	check(renewed.VerifyHostname("holder.local"))
	exchangeIssuedIdentities(t, pool, load("renew.crt", "holder.key"), peerPair, "peer.local", nil)
	if old.SerialNumber.Cmp(renewed.SerialNumber) == 0 || !bytes.Equal(old.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) {
		t.Fatal("incorrect renewal")
	}
	rekey := slices.Concat([]string{"ca", "rekey", file("renew.crt"), file("holder.key"), "--out-cert=" + file("changed.crt"), "--out-key=" + file("changed.key"), "--ca-root=" + root, "--password-file=" + pw}, base)
	run(false, slices.Concat(rekey, service)...)
	run(true, slices.Concat(rekey, identity("renew.crt", "holder.key"))...)
	changed := read("changed.crt")[0]
	check(changed.VerifyHostname("holder.local"))
	replacement := load("changed.crt", "changed.key")
	exchangeIssuedIdentities(t, pool, replacement, peerPair, "peer.local", nil)
	resumed := cfg.Clone()
	resumed.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	resumed.Certificates = []tls.Certificate{replacement}
	for _, want := range []bool{false, true} {
		status, state, _ := get(resumed, api+"/health")
		if status != 200 || state.DidResume != want {
			t.Fatalf("unexpected strict session resumption, wanted %v", want)
		}
	}
	if changed.SerialNumber.Cmp(renewed.SerialNumber) == 0 || bytes.Equal(renewed.RawSubjectPublicKeyInfo, changed.RawSubjectPublicKeyInfo) {
		t.Fatal("unchanged key")
	}
	run(true, slices.Concat(health, identity("changed.crt", "changed.key"))...)
	run(true, slices.Concat([]string{"ca", "revoke", changed.SerialNumber.String()}, base, auth, service)...)
	run(false, slices.Concat(health, identity("changed.crt", "changed.key"))...)
	run(true, slices.Concat(health, service)...)
	status, _, body := get(cfg, api+"/1.0/crl")
	if status != 200 {
		t.Fatalf("CRL status %d", status)
	}
	crl, err := x509.ParseRevocationList(body)
	check(err)
	check(crl.CheckSignatureFrom(read("changed.crt")[1]))
	if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(changed.SerialNumber) == 0 }) {
		t.Fatal("missing published serial")
	}
	if status, _, _ := get(resumed, api+"/health"); status == 200 {
		t.Fatal("resumed request accepted after revocation")
	}
	exchangeIssuedIdentities(t, pool, replacement, peerPair, "peer.local", crl)
	stop()
	if len(privateOrders) > 0 {
		for _, order := range privateOrders {
			if len(order) == 0 || bytes.Contains(serverLog.Bytes(), order) {
				t.Fatal("ACME order reference disclosed by CA logger")
			}
		}
		if !bytes.Contains(serverLog.Bytes(), []byte("/acme/[redacted]")) {
			t.Fatal("missing redacted ACME access events")
		}
	}
}

// Both endpoints authenticate a complete chain issued by the actual service.
// The receiver explicitly enforces the verified CRL on the last connection.
func exchangeIssuedIdentities(t *testing.T, pool *x509.CertPool, sender, receiver tls.Certificate, serverName string, crl *x509.RevocationList) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Bound a single loopback transaction like the health probe.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	blocked := errors.New("peer has been revoked")
	config := &tls.Config{
		Certificates: []tls.Certificate{receiver},
		MinVersion:   tls.VersionTLS13, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || !s.PeerCertificates[0].Equal(sender.Leaf) {
				return errors.New("unexpected client")
			}
			if crl != nil {
				if len(s.VerifiedChains[0]) < 2 || crl.CheckSignatureFrom(s.VerifiedChains[0][1]) != nil || time.Now().After(crl.NextUpdate) {
					return errors.New("untrusted publication")
				}
				for _, entry := range crl.RevokedCertificateEntries {
					if s.PeerCertificates[0].SerialNumber.Cmp(entry.SerialNumber) == 0 {
						return blocked
					}
				}
			}
			return nil
		},
	}
	outcome := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			outcome <- err
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, config)
		err = conn.HandshakeContext(ctx)
		if err == nil {
			_, err = conn.Write([]byte{1})
		}
		outcome <- err
	}()
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: pool, ServerName: serverName, Certificates: []tls.Certificate{sender}, MinVersion: tls.VersionTLS13}}
	conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	_, readErr := io.ReadFull(conn, response[:])
	select {
	case err := <-outcome:
		if crl != nil {
			if !errors.Is(err, blocked) || readErr == nil {
				t.Fatal("revoked peer reached consumer")
			}
		} else if err != nil || readErr != nil || response[0] != 1 {
			t.Fatalf("peer exchange failed: %v, %v", err, readErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
