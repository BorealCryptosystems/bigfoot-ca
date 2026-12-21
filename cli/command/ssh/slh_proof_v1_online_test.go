// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/urfave/cli"
	xssh "golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProofV1SSHCertificateRealCA(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SSH test issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(
		issuerTemplate, nil, issuerKey.Public(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	authTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ssh-operator"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	authDER, err := composite.CreateSLHCertificateFromIssuer(
		authTemplate, issuerDER, authKey.Public(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	servicePublic, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serviceTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames:    []string{"ca.example.invalid"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	serviceDER, err := x509.CreateCertificate(rand.Reader,
		serviceTemplate, serviceTemplate, servicePublic, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	writeCert := func(name string, der []byte) string {
		t.Helper()
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	passwordSeed := make([]byte, 32)
	if _, err := rand.Read(passwordSeed); err != nil {
		t.Fatal(err)
	}
	password := []byte(base64.RawURLEncoding.EncodeToString(passwordSeed))
	clear(passwordSeed)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password.txt")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	writeKey := func(name string, key any) string {
		t.Helper()
		block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuerPath := writeCert("issuer.crt", issuerDER)
	issuerKeyPath := writeKey("issuer.key", issuerKey)
	authPath := writeCert("auth.crt", authDER)
	authKeyPath := writeKey("auth.key", authKey)
	servicePath := writeCert("service.crt", serviceDER)
	serviceKeyPath := writeKey("service.key", serviceKey)
	_, userCAKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, hostCAKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userCAKeyPath := writeKey("ssh-user.key", userCAKey)
	hostCAKeyPath := writeKey("ssh-host.key", hostCAKey)
	authorityID := "slh-ssh-" + base64.RawURLEncoding.EncodeToString(password[:12])
	enableSSH := true
	cfg := &config.Config{
		Root: []string{issuerPath}, IntermediateCert: issuerPath,
		IntermediateKey: issuerKeyPath, Address: "127.0.0.1:0",
		ACMEAddress: "127.0.0.1:9001", ACMEPublicURL: "https://ca.example.invalid:9001",
		DNSNames: []string{"ca.example.invalid", "127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: authorityID, X509Profile: profile.String(),
			SLHProof: &config.SLHProofOptions{Enabled: true},
			Provisioners: provisioner.List{&provisioner.X5C{
				Type: "X5C", Name: "x5c-ssh",
				Roots:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER}),
				Claims: &provisioner.Claims{EnableSSHCA: &enableSSH},
			}},
		},
		SSH: &config.SSHConfig{UserKey: userCAKeyPath, HostKey: hostCAKeyPath},
		ServiceTLS: &config.ServiceTLSConfig{
			Cert: servicePath, Key: serviceKeyPath, Root: servicePath,
		},
		DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(folder, "ca.db")},
	}
	cfg.Init()
	configPath := filepath.Join(folder, "ca.json")
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := authority.New(loaded, authority.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Shutdown() })
	if err := a.ConfigureSLHProofHTTP(); err != nil {
		t.Fatal(err)
	}
	identity, err := a.GetTLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), a)))
		})
	})
	api.Route(router)
	server := httptest.NewUnstartedServer(router)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*identity}}
	server.StartTLS()
	t.Cleanup(server.Close)
	provider, err := a.LoadProvisionerByName("x5c-ssh")
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshKey, err := xssh.NewPublicKey(sshPublic)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(folder, "requested.pub")
	if err := os.WriteFile(publicPath, xssh.MarshalAuthorizedKey(sshKey), 0o644); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("slh-ssh-sign", flag.ContinueOnError)
	for _, name := range []string{
		"x5c-cert", "x5c-key", "provisioner-password-file", "ca-url",
		"root", "ca-root", "authority-id", "provisioner-id",
	} {
		set.String(name, "", "")
	}
	set.Bool("sign", false, "")
	set.Bool("no-agent", false, "")
	set.Bool("slh-proof-reference-only", false, "")
	set.Var(new(cli.StringSlice), "principal", "")
	if err := set.Parse([]string{
		"--sign", "--no-agent", "--principal=operator",
		"--x5c-cert=" + authPath, "--x5c-key=" + authKeyPath,
		"--provisioner-password-file=" + passwordPath,
		"--ca-url=" + server.URL, "--root=" + servicePath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + provider.GetID(),
		"operator", publicPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := certificateAction(cli.NewContext(cli.NewApp(), set, nil)); err != nil {
		t.Fatalf("CLI SLH-DSA SSHSign with real CA: %v", err)
	}
	certificatePath := filepath.Join(folder, "requested-cert.pub")
	encoded, err := os.ReadFile(certificatePath)
	if err != nil {
		t.Fatal(err)
	}
	issued, _, _, _, err := xssh.ParseAuthorizedKey(encoded)
	certificate, ok := issued.(*xssh.Certificate)
	if err != nil || !ok || certificate.KeyId != "operator" ||
		len(certificate.ValidPrincipals) != 1 ||
		certificate.ValidPrincipals[0] != "operator" {
		t.Fatalf("CLI SLH-DSA SSH certificate identity/principals: %v", err)
	}
	if err := os.Remove(certificatePath); err != nil {
		t.Fatal(err)
	}
	if err := set.Set("provisioner-id", "foreign-provisioner"); err != nil {
		t.Fatal(err)
	}
	if err := certificateAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil {
		t.Fatal("CLI SLH-DSA SSHSign accepted an unrelated provisioner ID")
	}
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatalf("SSH proof refusal wrote a certificate: %v", err)
	}
	if err := set.Set("provisioner-id", provider.GetID()); err != nil {
		t.Fatal(err)
	}
	if err := set.Set("slh-proof-reference-only", "true"); err != nil {
		t.Fatal(err)
	}
	if err := certificateAction(cli.NewContext(cli.NewApp(), set, nil)); err != nil {
		t.Fatalf("CLI SLH-DSA SSHSign by thumbprint with real CA: %v", err)
	}
	if _, err := os.Stat(certificatePath); err != nil {
		t.Fatalf("SSH thumbprint proof wrote no certificate: %v", err)
	}
}
