// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	caapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/go-chi/chi/v5"
	"github.com/smallstep/nosql"
	"github.com/urfave/cli"
)

func TestACMESLHCertificate(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		mode := slhdsa.Pure
		if driver == "badgerv2" {
			mode = slhdsa.Hash
		}
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(driver+"/"+profile.String(), func(t *testing.T) {
			testACMESLHIssuance(t, profile, driver)
		})
	}
}

func testACMESLHIssuance(t *testing.T, profile slhdsa.Profile, driver string) {
	dir := t.TempDir()
	password := []byte(rand.Text())
	defer clear(password)
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeKey := func(name string, k any) string {
		t.Helper()
		block, err := pemutil.Serialize(k, pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		return write(name, pem.EncodeToMemory(block))
	}
	passwordPath := write("password", password)
	issuer, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SLH issuer"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	limits := utils.SLHDERLimits(1 << 20)
	root, err := composite.CreateSLHCertificateFromIssuer(template, nil, issuer.Public(), issuer, limits)
	if err != nil {
		t.Fatal(err)
	}
	issuerPath := write("issuer.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
	pub, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(2)
	template.Subject = pkix.Name{CommonName: "localhost"}
	template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	service, err := x509.CreateCertificate(rand.Reader, template, template, pub, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	servicePath := write("service.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service}))
	cfg := &config.Config{
		Root:             []string{issuerPath},
		IntermediateCert: issuerPath,
		IntermediateKey:  writeKey("issuer.key", issuer),
		Address:          "127.0.0.1:0",
		ACMEAddress:      "127.0.0.1:9001",
		ACMEPublicURL:    "https://127.0.0.1:9001",
		DNSNames:         []string{"127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{
			AuthorityID:  "test-" + rand.Text(),
			X509Profile:  profile.String(),
			Provisioners: provisioner.List{&provisioner.ACME{Type: "ACME", Name: "test"}},
		},
		ServiceTLS: &config.ServiceTLSConfig{
			Cert: servicePath,
			Key:  writeKey("service.key", serviceKey),
			Root: servicePath,
		},
		DB: &db.Config{
			Type:       driver,
			DataSource: filepath.Join(dir, "ca.db"),
		},
	}
	server, site, webroot := newACMEIssuanceServer(t, cfg, password, false)
	folder := t.TempDir()
	certPath, keyPath := filepath.Join(folder, "cert.pem"), filepath.Join(folder, "key.pem")
	accountPath := filepath.Join(folder, "account.jwe")
	app := cli.NewApp()
	app.Commands = []cli.Command{certificateCommand()}
	args := []string{
		"bigfoot", "certificate", "--kty=" + profile.String(),
		"--acme=" + server.URL + "/acme/test/directory",
		"--root=" + servicePath, "--ca-root=" + issuerPath,
		"--password-file=" + passwordPath,
		"--acme-account-file=" + accountPath, "--acme-account-password-file=" + write("account.pass", []byte(rand.Text())),
	}
	if driver == "badgerv1" {
		addr := site.Listener.Addr().String()
		site.Close()
		args = append(args, "--standalone", "--http-listen="+addr)
	} else {
		args = append(args, "--webroot="+webroot)
	}
	args = append(args, "127.0.0.1", certPath, keyPath)
	if driver == "bbolt" {
		wrong := append([]string(nil), args...)
		wrong[2] = "--kty=HashSLH-DSA-SHA2-128f"
		wrong[len(wrong)-2] = certPath + ".refused"
		wrong[len(wrong)-1] = keyPath + ".refused"
		if err := app.Run(wrong); err == nil || !strings.Contains(err.Error(), "CSR is unacceptable") {
			t.Fatalf("wrong issuer profile was not rejected as a bad CSR: %v", err)
		}
		if _, err := os.Lstat(certPath + ".refused"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("certificate written on refusal")
		}
		// The subject key and order reference survive every post-order failure.
		checkSignedOrderFiles(t, server.URL, accountPath, certPath+".refused.order")
		retained, err := os.ReadFile(keyPath + ".refused")
		if err != nil || !bytes.HasPrefix(retained, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
			t.Fatal("encrypted subject key lost on refusal")
		}
	}
	if err := app.Run(args); err != nil {
		t.Fatal(err)
	}
	checkSignedOrderFiles(t, server.URL, accountPath, certPath+".order")
	if driver != "badgerv1" {
		entries, err := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge"))
		if err != nil || len(entries) != 0 {
			t.Fatal("challenge was not cleaned up")
		}
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("missing certificate")
	}
	leaf, err := composite.ParseSLHCertificate(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, _ := pem.Decode(secret)
	if encrypted == nil || encrypted.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("unencrypted key")
	}
	parsed, err := pemutil.ParseKey(secret, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(*slhdsa.PrivateKey)
	if !ok || key.Profile() != profile {
		t.Fatal("wrong subject key")
	}
	spki, err := slhdsa.MarshalSPKI(key.PublicKey())
	if err != nil || !bytes.Equal(spki, leaf.SubjectPublicKeyInfoDER()) {
		t.Fatal("certificate key mismatch")
	}
	usageContext := cli.NewContext(cli.NewApp(), flag.NewFlagSet("test", flag.ContinueOnError), nil)
	if err := validateACMEPath(usageContext, root, [][]byte{block.Bytes}, limits); err != nil {
		t.Fatal(err)
	}
	if err := validateACMEPath(usageContext, service, [][]byte{block.Bytes, root}, limits); err == nil {
		t.Fatal("accepted untrusted issuer")
	}
	if err := app.Run(args); err == nil {
		t.Fatal("overwrote existing outputs")
	}
	after, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(secret, after) {
		t.Fatal("changed existing key")
	}
}

func TestACMESLHRejectsIncompatibleOptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	for _, flag := range []string{"--offline", "--token=unused", "--kms=unused", "--set=x=y", "--curve=P-256", "--size=256"} {
		app := cli.NewApp()
		app.Commands = []cli.Command{certificateCommand()}
		err := app.Run([]string{"bigfoot", "certificate", "--kty=SLH-DSA-SHA2-128f", "--acme=https://ca.example.invalid/directory", flag, "example.invalid", path, path + ".key"})
		if err == nil || !strings.Contains(err.Error(), "SLH ACME requires an online directory") {
			t.Fatalf("expected incompatible option refusal for %s, got %v", flag, err)
		}
	}
	if err := writeSLHACMEOutput(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeSLHACMEOutput(path, []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Fatal("output was replaced")
	}
}

// newSignedACMEServer exercises the real authority, ACME API, persistent
// store and HTTP-01 challenge server, entirely over loopback.
func newSignedACMEServer(t *testing.T, cfg *config.Config, password []byte, configure ...func(*httptest.Server)) (*httptest.Server, *httptest.Server, string) {
	t.Helper()
	return newACMEIssuanceServer(t, cfg, password, true, configure...)
}

func newACMEIssuanceServer(t *testing.T, cfg *config.Config, password []byte, lifecycle bool,
	configure ...func(*httptest.Server)) (*httptest.Server, *httptest.Server, string) {
	t.Helper()
	cfg.Init()
	a, err := authority.New(cfg, authority.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	// The standalone ACME fixture also covers stores that cannot run the
	// HTTP proof protocol. Only mount the CA lifecycle API when requested.
	if lifecycle && cfg.SLHProofActive() {
		if err := a.ConfigureSLHProofHTTP(); err != nil {
			t.Fatal(err)
		}
	}
	identity, err := a.GetTLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	backend := a.GetDatabase().(nosql.DB)
	store, err := acmeNoSQL.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	role := []byte("test_acme_authority_role")
	if err := backend.CreateTable(role); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeEmptyOrdersV3(t.Context(), acmeNoSQL.OrderV3Limits{}, role, []byte("role"), []byte("test")); err != nil {
		t.Fatal(err)
	}
	base := authority.NewContext(t.Context(), a)
	base = acme.NewContext(base, store, acme.NewClient(), acme.NewLinker("", "acme"), nil)
	router := chi.NewRouter()
	if lifecycle {
		caapi.Route(router)
	}
	router.Route("/acme", func(r chi.Router) { acmeapi.Route(r) })
	server := httptest.NewUnstartedServer(router)
	server.Config.BaseContext = func(net.Listener) context.Context { return base }
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{*identity},
		MinVersion:   tls.VersionTLS12,
	}
	for _, option := range configure {
		option(server)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	webroot := t.TempDir()
	site := httptest.NewServer(http.FileServer(http.Dir(webroot)))
	t.Cleanup(site.Close)
	previous := acme.InsecurePortHTTP01
	acme.InsecurePortHTTP01 = site.Listener.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { acme.InsecurePortHTTP01 = previous })
	return server, site, webroot
}
