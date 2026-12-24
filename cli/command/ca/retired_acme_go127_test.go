// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	sdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestRetiredACMEAliases(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		binary = buildCompositeCLI(t, t.TempDir())
	}
	webroot := t.TempDir()
	site := httptest.NewServer(http.FileServer(http.Dir(webroot)))
	defer site.Close()
	previous := acme.InsecurePortHTTP01
	acme.InsecurePortHTTP01 = site.Listener.Addr().(*net.TCPAddr).Port
	defer func() { acme.InsecurePortHTTP01 = previous }()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) *x509.Certificate {
		t.Helper()
		raw, err := os.ReadFile(file)
		check(err)
		b, _ := pem.Decode(raw)
		if b == nil {
			t.Fatal("missing certificate")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		check(err)
		return cert
	}
	address := func() string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		check(err)
		addr := listener.Addr().String()
		check(listener.Close())
		return addr
	}
	var previousIssuer *x509.Certificate
	var oldProof func(*x509.Certificate)
	for generation := 0; generation < 2; generation++ {
		exerciseCLIWithOptions(t, false, nil, nil, func(cfg *config.Config, password []byte, dir, issuerPath, subject string) {
			issuer := read(issuerPath)
			cfg.Address = address()
			cfg.ACMEAddress = address()
			cfg.ACMEPublicURL = "https://" + cfg.ACMEAddress
			apiURL := "https://" + cfg.Address
			cfg.CRL = &config.CRLConfig{Enabled: true, GenerateOnRevoke: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}, IDPurl: apiURL + "/1.0/crl"}
			cfg.Init()
			roots := x509.NewCertPool()
			roots.AddCert(read(cfg.ServiceTLS.Root))
			httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
			t.Cleanup(httpClient.CloseIdleConnections)
			start := func(initialize bool) func() {
				instance, err := sdk.New(cfg, sdk.WithQuiet(true), sdk.WithPassword(password), sdk.WithLocalStoreInitialization(initialize))
				check(err)
				done := make(chan error, 1)
				go func() { done <- instance.Run() }()
				stopped := false
				stop := func() {
					if stopped {
						return
					}
					stopped = true
					check(instance.Stop())
					if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
						t.Error(err)
					}
				}
				t.Cleanup(stop)
				// Same supervision bound as the CA binary lifecycle fixture.
				deadline := time.Now().Add(30 * time.Second)
				for time.Now().Before(deadline) {
					resp, err := httpClient.Get(apiURL + "/health")
					if err == nil {
						resp.Body.Close()
						if resp.StatusCode == http.StatusOK {
							return stop
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Fatal("CA did not become ready")
				return nil
			}
			stop := start(true)
			pass := filepath.Join(dir, "password")
			check(os.WriteFile(pass, []byte(rand.Text()), 0600))
			keyPass := filepath.Join(dir, "key-password")
			check(os.WriteFile(keyPass, []byte(rand.Text()), 0600))
			account := filepath.Join(dir, "account.jwe")
			base := cfg.ACMEPublicURL + "/acme/test"
			invoke := runCompositeCLI(t, binary, dir)
			issue := func(index int) string {
				crt := filepath.Join(dir, fmt.Sprintf("leaf-%d.pem", index))
				check(invoke("certificate", "--acme="+base+"/directory", "--acme-account-file="+account,
					"--acme-account-password-file="+pass, "--root="+cfg.ServiceTLS.Root, "--ca-root="+issuerPath,
					"--webroot="+webroot, "--password-file="+keyPass, "--kty="+subject, "127.0.0.1", crt, crt+".key"))
				if !slices.Contains(read(crt).CRLDistributionPoints, cfg.CRL.IDPurl) {
					t.Fatal("missing original distribution point")
				}
				return crt
			}
			first := issue(0)
			client, err := cautils.OpenKEMACMEAccount(base+"/directory", account, pass, sdk.WithRootFile(cfg.ServiceTLS.Root))
			check(err)
			if generation == 1 {
				if !bytes.Equal(issuer.RawSubject, previousIssuer.RawSubject) || bytes.Equal(issuer.RawSubjectPublicKeyInfo, previousIssuer.RawSubjectPublicKeyInfo) {
					t.Fatal("fixture must reuse the name but rotate both keys")
				}
				check(client.RevokeCertificate(read(first), nil))
				verifyRetiredList(t, httpClient, cfg.CRL.IDPurl, issuer, previousIssuer, read(first))
				oldProof(issuer)
				return
			}
			previousIssuer = issuer
			second := issue(1)
			stop()
			cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 = fmt.Sprintf("%x", sha256.Sum256(issuer.Raw))
			start(false)
			oldProof = func(successor *x509.Certificate) {
				for index, prefix := range []string{"/acme/test", "/2.0/acme/test"} {
					endpoint := cfg.ACMEPublicURL + prefix
					leaf := read([]string{first, second}[index])
					request := func(method, path string, body []byte, status int) *http.Response {
						t.Helper()
						req, err := http.NewRequestWithContext(t.Context(), method, endpoint+path, bytes.NewReader(body))
						check(err)
						if method == http.MethodPost {
							req.Header.Set("Content-Type", "application/jose+json")
						}
						resp, err := httpClient.Do(req)
						check(err)
						if resp.StatusCode != status {
							resp.Body.Close()
							t.Fatalf("%s %s%s returned %d, expected %d", method, prefix, path, resp.StatusCode, status)
						}
						return resp
					}
					directory := request("GET", "/directory", nil, 200)
					var links struct{ NewNonce, RevokeCert string }
					check(json.NewDecoder(directory.Body).Decode(&links))
					directory.Body.Close()
					if links.NewNonce != base+"/new-nonce" || links.RevokeCert != base+"/revoke-cert" {
						t.Fatal("wrong canonical links")
					}
					request("HEAD", "/directory", nil, 200).Body.Close()
					request("GET", "/new-nonce", nil, 204).Body.Close()
					for _, path := range []string{"/new-account", "/new-order", "/order/id/finalize", "/account/id", "/key-change", "/order/id", "/certificate/id"} {
						request("POST", path, nil, 403).Body.Close()
					}
					request("GET", "/revoke-cert", nil, 403).Body.Close()
					request("POST", "/revoke-cert", []byte("{}"), 400).Body.Close()
					if index == 0 {
						check(invoke("revoke", "--cert="+first, "--ca-root="+issuerPath, "--acme="+base+"/directory", "--acme-account-file="+account, "--acme-account-password-file="+pass, "--check-crl", "--ca-url="+apiURL, "--root="+cfg.ServiceTLS.Root))
					} else {
						nonce := request("HEAD", "/new-nonce", nil, 200)
						nonce.Body.Close()
						if nonce.Header.Get("Replay-Nonce") == "" {
							t.Fatal("missing nonce")
						}
						options := new(jose.SignerOptions).WithHeader("nonce", nonce.Header.Get("Replay-Nonce")).WithHeader("kid", client.AccountURL()).WithHeader("url", endpoint+"/revoke-cert")
						signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(client.Key.Algorithm), Key: client.Key.Key}, options)
						check(err)
						payload, err := json.Marshal(map[string]string{"certificate": base64.RawURLEncoding.EncodeToString(leaf.Raw)})
						check(err)
						signed, err := signer.Sign(payload)
						check(err)
						request("POST", "/revoke-cert", []byte(signed.FullSerialize()), 200).Body.Close()
					}
					verifyRetiredList(t, httpClient, cfg.CRL.IDPurl, issuer, successor, leaf)
				}
			}
		})
	}
}

func verifyRetiredList(t *testing.T, client *http.Client, url string, parent, other, leaf *x509.Certificate) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("missing original CRL")
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxCompositeCRLDERBytes, MaxDepth: 32, MaxElements: 10000}
	list, err := composite.ParseRevocationList(raw, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, cert := range []*x509.Certificate{parent, other} {
		issuer, err := composite.ParseCompositeIssuer(cert.Raw, limits)
		if err != nil {
			t.Fatal(err)
		}
		if (list.VerifySignature(issuer.SubjectPublicKey()) == nil) != (cert == parent) {
			t.Fatal("CRL signer mismatch")
		}
	}
	meta, err := list.Metadata()
	if err != nil || meta.Number == nil || meta.ThisUpdate.After(time.Now()) || !meta.NextUpdate.After(time.Now()) {
		t.Fatal("invalid CRL metadata")
	}
	for _, entry := range meta.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return
		}
	}
	t.Fatal("revoked serial missing")
}
