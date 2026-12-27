// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProofV1CLIRenewRealCA(t *testing.T) {
	testSLHProofV1CLILifecycleRealCA(t, false)
}

func TestSLHProofV1CLIRenewClassicIssuer(t *testing.T) {
	testSLHProofV1CLILifecycleRealCA(t, true)
}

func testSLHProofV1CLILifecycleRealCA(t *testing.T, classicalIssuer bool) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	var issuerKey crypto.Signer
	if classicalIssuer {
		_, issuerKey, err = ed25519.GenerateKey(rand.Reader)
	} else {
		issuerKey, err = slhdsa.GenerateKey(rand.Reader, profile)
	}
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	var issuerDER []byte
	if classicalIssuer {
		issuerDER, err = x509.CreateCertificate(rand.Reader, issuerTemplate,
			issuerTemplate, issuerKey.Public(), issuerKey)
	} else {
		issuerDER, err = composite.CreateSLHCertificateFromIssuer(issuerTemplate,
			nil, issuerKey.Public(), issuerKey, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !slhProofV1SelfSignedAnchor(issuerDER, 1<<20) {
		t.Fatal("self-signed X5C anchor was not recognized")
	}
	servicePublic, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serviceTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames:    []string{"ca.example.invalid"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	serviceDER, err := x509.CreateCertificate(rand.Reader, serviceTemplate,
		serviceTemplate, servicePublic, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	writeCertificate := func(name string, der []byte) string {
		t.Helper()
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	password := []byte(base64.RawStdEncoding.EncodeToString(secret))
	defer clear(password)
	writeKey := func(name string, key any) string {
		t.Helper()
		block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			t.Fatalf("encrypt SLH test key: %v", err)
		}
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuerPath := writeCertificate("issuer.crt", issuerDER)
	issuerKeyPath := writeKey("issuer.key", issuerKey)
	servicePath := writeCertificate("service.crt", serviceDER)
	serviceKeyPath := writeKey("service.key", serviceKey)
	passwordPath := filepath.Join(folder, "password.txt")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authorityID := "slh-cli-" + base64.RawURLEncoding.EncodeToString(secret[:12])
	cfg := &config.Config{
		Root: []string{issuerPath}, IntermediateCert: issuerPath,
		IntermediateKey: issuerKeyPath, Address: "127.0.0.1:0",
		ACMEAddress: "127.0.0.1:9001", ACMEPublicURL: "https://ca.example.invalid:9001",
		DNSNames: []string{"ca.example.invalid", "127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{
			X509Profile: func() string {
				if classicalIssuer {
					return "classic"
				}
				return profile.String()
			}(), AuthorityID: authorityID,
			Backdate: &provisioner.Duration{},
			SLHProof: &config.SLHProofOptions{Enabled: true},
			Provisioners: provisioner.List{
				&provisioner.JWK{
					Type: "JWK", Name: "test", Key: &jose.JSONWebKey{
						Key: jwkPublic, KeyID: "test", Algorithm: string(jose.EdDSA), Use: "sig",
					},
				},
				&provisioner.X5C{
					Type: "X5C", Name: "x5c-test",
					Roots: pem.EncodeToMemory(&pem.Block{
						Type: "CERTIFICATE", Bytes: issuerDER,
					}),
				},
			},
		},
		ServiceTLS: &config.ServiceTLSConfig{
			Cert: servicePath, Key: serviceKeyPath, Root: servicePath,
		},
		DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(folder, "ca.db")},
		CRL: &config.CRLConfig{
			Enabled: true, GenerateOnRevoke: true,
			CacheDuration: &provisioner.Duration{Duration: time.Hour},
			IDPurl:        "https://ca.example.invalid/1.0/crl",
		},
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
	if err := a.GenerateCertificateRevocationList(); err != nil {
		t.Fatal(err)
	}
	identity, err := a.GetTLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if len(identity.Certificate) == 0 || !bytes.Equal(identity.Certificate[0], serviceDER) {
		t.Fatal("CA did not use the explicitly configured HTTPS identity")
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

	tlsRoots := x509.NewCertPool()
	clientTLSRootPath := servicePath
	// HTTPS uses ServiceTLS independently of the certificate issuer profile.
	serviceCertificate, err := x509.ParseCertificate(serviceDER)
	if err != nil {
		t.Fatal(err)
	}
	tlsRoots.AddCert(serviceCertificate)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: tlsRoots, ServerName: "ca.example.invalid",
	}}
	t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{Transport: transport}
	jwtSigner, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA, Key: jwkPrivate,
	}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	tokenNow := time.Now().UTC()
	claims := jose.Claims{
		ID: "slh-cli-sign", Issuer: "test", Subject: "test.example.invalid",
		Audience:  []string{loaded.GetAudiences().Sign[0]},
		IssuedAt:  jose.NewNumericDate(tokenNow),
		NotBefore: jose.NewNumericDate(tokenNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(tokenNow.Add(time.Minute)),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwtSigner.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	ott, err := token.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "test.example.invalid"},
		DNSNames: []string{"test.example.invalid"},
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	requestBody, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csrDER,
		})),
		"ott": ott,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := httpClient.Post(server.URL+"/sign", "application/json",
		bytes.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	encoded, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusCreated {
		var rejected struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(encoded, &rejected)
		t.Fatalf("SLH-DSA fixture issuance: HTTP %d, message %q, read %v, close %v",
			response.StatusCode, rejected.Message, readErr, closeErr)
	}
	var issued api.SignResponse
	if err := json.Unmarshal(encoded, &issued); err != nil || issued.ServerPEM.Raw == nil {
		t.Fatalf("SLH-DSA fixture certificate: %v", err)
	}
	if slhProofV1SelfSignedAnchor(issued.ServerPEM.Raw, 1<<20) {
		t.Fatal("issued leaf was mistaken for a self-signed X5C anchor")
	}
	certPath := filepath.Join(folder, "issued.crt")
	if err := os.WriteFile(certPath, append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.ServerPEM.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})...), 0o600); err != nil {
		t.Fatal(err)
	}
	authLeafPath := writeCertificate("x5c-auth-leaf.crt", issued.ServerPEM.Raw)
	keyPath := writeKey("subject.key", subjectKey)
	parsed, err := x509.ParseCertificate(issued.ServerPEM.Raw)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := a.LoadProvisionerByCertificate(parsed)
	if err != nil {
		t.Fatal(err)
	}
	x5cProvisioner, err := a.LoadProvisionerByName("x5c-test")
	if err != nil {
		t.Fatal(err)
	}
	signKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	signCSR, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "test.example.invalid"},
		DNSNames: []string{"test.example.invalid"},
	}, signKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	signCSRPath := filepath.Join(folder, "x5c-sign.csr")
	if err := os.WriteFile(signCSRPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: signCSR,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(folder, "x5c-signed.crt")
	signSet := flag.NewFlagSet("slh-cli-sign", flag.ContinueOnError)
	signSet.String("x5c-cert", "", "")
	signSet.String("x5c-key", "", "")
	signSet.Var(new(cli.StringSlice), "x5c-chain", "")
	signSet.String("password-file", "", "")
	signSet.String("ca-url", "", "")
	signSet.String("root", "", "")
	signSet.String("ca-root", "", "")
	signSet.String("authority-id", "", "")
	signSet.String("provisioner-id", "", "")
	signSet.Bool("slh-proof-reference-only", false, "")
	if err := signSet.Parse([]string{
		"--x5c-cert=" + authLeafPath,
		"--x5c-key=" + keyPath,
		"--x5c-chain=" + issuerPath,
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + x5cProvisioner.GetID(),
		signCSRPath, signedPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := signCertificateAction(cli.NewContext(cli.NewApp(), signSet, nil)); err != nil {
		t.Fatalf("CLI SLH-DSA X5C Sign with real CA: %v", err)
	}
	signedPEM, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	signedBlock, _ := pem.Decode(signedPEM)
	if signedBlock == nil {
		t.Fatal("CLI SLH-DSA X5C Sign wrote no certificate")
	}
	signedLeaf, err := x509.ParseCertificate(signedBlock.Bytes)
	signSPKI, spkiErr := slhdsa.MarshalSPKI(signKey.PublicKey())
	if spkiErr != nil {
		t.Fatal(spkiErr)
	}
	if err != nil || !bytes.Equal(signedLeaf.RawSubjectPublicKeyInfo,
		signSPKI) {
		t.Fatalf("CLI SLH-DSA X5C Sign returned the wrong key: %v", err)
	}
	if err := os.Remove(signedPath); err != nil {
		t.Fatal(err)
	}
	if err := signSet.Set("slh-proof-reference-only", "true"); err != nil {
		t.Fatal(err)
	}
	if err := signCertificateAction(cli.NewContext(cli.NewApp(), signSet, nil)); err != nil {
		t.Fatalf("CLI SLH-DSA X5C Sign by thumbprint: %v", err)
	}
	if _, err := os.Stat(signedPath); err != nil {
		t.Fatalf("CLI SLH-DSA X5C Sign by thumbprint wrote no certificate: %v", err)
	}
	if err := os.Remove(signedPath); err != nil {
		t.Fatal(err)
	}
	if err := signSet.Set("provisioner-id", prov.GetID()); err != nil {
		t.Fatal(err)
	}
	if err := signCertificateAction(cli.NewContext(cli.NewApp(), signSet, nil)); err == nil {
		t.Fatal("CLI SLH-DSA X5C Sign accepted the wrong provisioner ID")
	}
	if _, err := os.Stat(signedPath); !os.IsNotExist(err) {
		t.Fatalf("wrong-provisioner refusal wrote an output: %v", err)
	}
	renewedPath := filepath.Join(folder, "renewed.crt")
	set := flag.NewFlagSet("slh-cli-renew", flag.ContinueOnError)
	set.Var(new(cli.StringSlice), "expected-eku", "")
	set.String("password-file", "", "")
	set.String("ca-url", "", "")
	set.String("root", "", "")
	set.String("ca-root", "", "")
	set.String("authority-id", "", "")
	set.String("provisioner-id", "", "")
	set.Int64("slh-proof-max-response-bytes", 0, "")
	set.String("out", "", "")
	set.Bool("force", false, "")
	if err := set.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + prov.GetID(),
		"--out=" + renewedPath,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := slhRenewOnce(ctx, certPath, keyPath, 1<<20, func() error { return nil }); err != nil {
		t.Fatalf("CLI SLH-DSA renewal with real CA: %v", err)
	}
	renewedPEM, err := os.ReadFile(renewedPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(renewedPEM)
	if block == nil || bytes.Equal(block.Bytes, issued.ServerPEM.Raw) {
		t.Fatal("CLI SLH-DSA renewal did not produce a new certificate")
	}
	checkPath := func(leafDER []byte) {
		t.Helper()
		if classicalIssuer {
			root, rootErr := x509.ParseCertificate(issuerDER)
			leaf, leafErr := x509.ParseCertificate(leafDER)
			if rootErr != nil || leafErr != nil || leaf.CheckSignatureFrom(root) != nil {
				t.Fatalf("classical issuer path: root %v, leaf %v", rootErr, leafErr)
			}
			return
		}
		if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
			[][]byte{leafDER}, composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageServerAuth,
				DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}); err != nil {
			t.Fatalf("SLH issuer path: %v", err)
		}
	}
	checkPath(block.Bytes)
	if err := ctx.Set("authority-id", "wrong-logical-authority"); err != nil {
		t.Fatal(err)
	}
	wrongAuthorityOutput := filepath.Join(folder, "wrong-authority.crt")
	if err := ctx.Set("out", wrongAuthorityOutput); err != nil {
		t.Fatal(err)
	}
	testSLHDaemonStopsAfterRealFailure(t, func() error {
		return slhRenewOnce(ctx, certPath, keyPath, 1<<20, func() error { return nil })
	})
	if _, err := os.Stat(wrongAuthorityOutput); !os.IsNotExist(err) {
		t.Fatalf("foreign-authority refusal wrote an output: %v", err)
	}
	if err := ctx.Set("authority-id", authorityID); err != nil {
		t.Fatal(err)
	}
	if err := ctx.Set("slh-proof-max-response-bytes", "1"); err != nil {
		t.Fatal(err)
	}
	shortResponseOutput := filepath.Join(folder, "short-response.crt")
	if err := ctx.Set("out", shortResponseOutput); err != nil {
		t.Fatal(err)
	}
	testSLHDaemonStopsAfterRealFailure(t, func() error {
		return slhRenewOnce(ctx, certPath, keyPath, 1<<20, func() error { return nil })
	})
	if _, err := os.Stat(shortResponseOutput); !os.IsNotExist(err) {
		t.Fatalf("oversized-response refusal wrote an output: %v", err)
	}
	newCertPath := filepath.Join(folder, "rekeyed.crt")
	newKeyPath := filepath.Join(folder, "rekeyed.key")
	rekeySet := flag.NewFlagSet("slh-cli-rekey", flag.ContinueOnError)
	rekeySet.Var(new(cli.StringSlice), "expected-eku", "")
	rekeySet.String("password-file", "", "")
	rekeySet.String("ca-url", "", "")
	rekeySet.String("root", "", "")
	rekeySet.String("ca-root", "", "")
	rekeySet.String("authority-id", "", "")
	rekeySet.String("provisioner-id", "", "")
	rekeySet.Bool("slh-proof-reference-only", false, "")
	rekeySet.String("out-cert", "", "")
	rekeySet.String("out-key", "", "")
	rekeySet.Bool("force", false, "")
	if err := rekeySet.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + prov.GetID(),
		"--slh-proof-reference-only",
		"--out-cert=" + newCertPath,
		"--out-key=" + newKeyPath,
	}); err != nil {
		t.Fatal(err)
	}
	rekeyContext := cli.NewContext(cli.NewApp(), rekeySet, nil)
	if err := slhRekeyOnce(rekeyContext, certPath, keyPath, 1<<20,
		func() error { return nil }); err != nil {
		t.Fatalf("CLI SLH-DSA rekey with real CA: %v", err)
	}
	rekeyedPEM, err := os.ReadFile(newCertPath)
	if err != nil {
		t.Fatal(err)
	}
	rekeyedBlock, _ := pem.Decode(rekeyedPEM)
	if rekeyedBlock == nil || bytes.Equal(rekeyedBlock.Bytes, issued.ServerPEM.Raw) {
		t.Fatal("CLI SLH-DSA rekey did not produce a new certificate")
	}
	rekeyed, err := x509.ParseCertificate(rekeyedBlock.Bytes)
	if err != nil || bytes.Equal(rekeyed.RawSubjectPublicKeyInfo,
		parsed.RawSubjectPublicKeyInfo) {
		t.Fatalf("CLI SLH-DSA rekey did not change the subject key: %v", err)
	}
	checkPath(rekeyedBlock.Bytes)
	if _, err := os.Stat(newKeyPath); err != nil {
		t.Fatalf("CLI SLH-DSA rekey did not write the new key: %v", err)
	}
	revokeSet := flag.NewFlagSet("slh-cli-revoke", flag.ContinueOnError)
	revokeSet.String("cert", "", "")
	revokeSet.String("key", "", "")
	revokeSet.String("password-file", "", "")
	revokeSet.String("ca-url", "", "")
	revokeSet.String("root", "", "")
	revokeSet.String("ca-root", "", "")
	revokeSet.String("authority-id", "", "")
	revokeSet.String("provisioner-id", "", "")
	revokeSet.Bool("slh-proof-reference-only", false, "")
	revokeSet.String("reasonCode", "", "")
	if err := revokeSet.Parse([]string{
		"--cert=" + certPath,
		"--key=" + keyPath,
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + x5cProvisioner.GetID(),
		"--slh-proof-reference-only",
	}); err != nil {
		t.Fatal(err)
	}
	revokeContext := cli.NewContext(cli.NewApp(), revokeSet, nil)
	if err := revokeContext.Set("authority-id", "wrong-logical-authority"); err != nil {
		t.Fatal(err)
	}
	if err := revokeCertificateAction(revokeContext); err == nil {
		t.Fatal("CLI SLH-DSA X5C Revoke accepted a foreign logical authority")
	}
	if err := revokeContext.Set("authority-id", authorityID); err != nil {
		t.Fatal(err)
	}
	assertRecordedRevocation(t, revokeContext, parsed.SerialNumber.String())
	if err := revokeCertificateAction(revokeContext); err == nil {
		t.Fatal("CLI SLH-DSA X5C Revoke accepted a repeated revocation")
	}
}
