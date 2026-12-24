// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/smallstep/nosql"
	"github.com/urfave/cli"
	"golang.org/x/crypto/ssh"
)

func testIssueSLHCertificateOnline(t *testing.T, classicalIssuer bool) {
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
	now := time.Now()
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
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
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	authorityID := "slh-online-" + base64.RawURLEncoding.EncodeToString(secret[:12])
	password := []byte(base64.RawStdEncoding.EncodeToString(secret))
	defer clear(password)
	folder := t.TempDir()
	passwordPath := filepath.Join(folder, "password.txt")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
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
	issuerPath := writeCertificate("issuer.crt", issuerDER)
	issuerKeyPath := writeKey("issuer.key", issuerKey)
	servicePath := writeCertificate("service.crt", serviceDER)
	serviceKeyPath := writeKey("service.key", serviceKey)
	_, sshUserKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, sshHostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshUserKeyPath := writeKey("ssh-user.key", sshUserKey)
	sshHostKeyPath := writeKey("ssh-host.key", sshHostKey)
	clientTLSRootPath := servicePath
	if classicalIssuer {
		clientTLSRootPath = issuerPath
	}
	jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enableSSHCA := true
	cfg := &config.Config{
		Root: []string{issuerPath}, IntermediateCert: issuerPath,
		IntermediateKey: issuerKeyPath, Address: "127.0.0.1:0",
		ACMEAddress: "127.0.0.1:9001", ACMEPublicURL: "https://ca.example.invalid:9001",
		DNSNames: []string{"ca.example.invalid", "127.0.0.1"},
		AuthorityConfig: &config.AuthConfig{
			EnableAdmin: true,
			AuthorityID: authorityID,
			SLHProof:    &config.SLHProofOptions{Enabled: true},
			X509Profile: func() string {
				if classicalIssuer {
					return "classic"
				}
				return profile.String()
			}(),
			Provisioners: provisioner.List{&provisioner.JWK{
				Type: "JWK", Name: "test", Key: &jose.JSONWebKey{
					Key: jwkPublic, KeyID: "test", Algorithm: string(jose.EdDSA), Use: "sig",
				},
			}, &provisioner.X5C{
				Type: "X5C", Name: "x5c-test", Roots: pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: issuerDER,
				}),
				Claims: &provisioner.Claims{EnableSSHCA: &enableSSHCA},
			}, &provisioner.ACME{
				Type: "ACME", Name: "acme-test", RequireEAB: true,
			}},
		},
		SSH: &config.SSHConfig{UserKey: sshUserKeyPath, HostKey: sshHostKeyPath},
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
	loaded, err := initializeSLHStore(configPath, password)
	if err != nil {
		t.Fatal(err)
	}
	a, err := authority.New(loaded, authority.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	authorityClosed := false
	t.Cleanup(func() {
		if !authorityClosed {
			_ = a.Shutdown()
		}
	})
	if err := a.ConfigureSLHProofHTTP(); err != nil {
		t.Fatal(err)
	}
	identity, err := a.GetTLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	backend, ok := a.GetDatabase().(nosql.DB)
	if !ok {
		t.Fatal("SLH test authority has no ACME-compatible database")
	}
	acmeStore, err := acmeNoSQL.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := authority.NewContext(r.Context(), a)
			ctx = admin.NewContext(ctx, a.GetAdminDatabase())
			ctx = acme.NewDatabaseContext(ctx, acmeStore)
			start := time.Now()
			recorder := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(recorder, r.WithContext(ctx))
			// Use the route template only. Request URLs and proof headers are private.
			t.Logf("SLH server method=%s route=%s status=%d duration=%s context=%v",
				r.Method, chi.RouteContext(r.Context()).RoutePattern(), recorder.Status(), time.Since(start), r.Context().Err())
		})
	})
	api.Route(router)
	router.Route("/admin", func(r chi.Router) {
		adminapi.Route(r,
			adminapi.WithACMEResponder(adminapi.NewACMEAdminResponder()),
			adminapi.WithPolicyResponder(adminapi.NewPolicyAdminResponder()),
			adminapi.WithWebhookResponder(adminapi.NewWebhookAdminResponder()),
		)
	})
	loggedRouter, textLog, jsonLog := slhTestLoggedHandler(t, router)
	server := httptest.NewUnstartedServer(loggedRouter)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*identity}}
	server.StartTLS()
	t.Cleanup(server.Close)
	set := flag.NewFlagSet("slh-online", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("password-file", "", "")
	set.String("ca-url", "", "")
	set.String("root", "", "")
	set.String("ca-root", "", "")
	if err := set.Parse([]string{
		"--kty=" + profile.String(), "--password-file=" + passwordPath,
		"--ca-url=" + server.URL, "--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	flow, err := cautils.NewCertificateFlow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	jwtSigner, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA, Key: jwkPrivate,
	}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	tokenNow := time.Now().UTC()
	claims := jose.Claims{
		ID: "slh-cli-sign", Issuer: "test", Subject: "test.smallstep.com",
		Audience:  []string{loaded.GetAudiences().Sign[0]},
		IssuedAt:  jose.NewNumericDate(tokenNow),
		NotBefore: jose.NewNumericDate(tokenNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(tokenNow.Add(time.Minute)),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwtSigner.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	ott, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(folder, "issued.crt")
	keyPath := filepath.Join(folder, "issued.key")
	if err := issueSLHCertificate(ctx, flow, ott, "test.smallstep.com",
		[]string{"test.smallstep.com"}, certPath, keyPath); err != nil {
		t.Fatalf("SLH initial issuance failed (%T): %v", err, err)
	}
	encoded, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("CLI did not write certificate")
	}
	issued, err := composite.ParseSLHCertificate(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	if classicalIssuer {
		root, parseErr := x509.ParseCertificate(issuerDER)
		leaf, leafErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || leafErr != nil || leaf.CheckSignatureFrom(root) != nil {
			t.Fatalf("CLI classical issuer signature: %v", parseErr)
		}
	} else {
		issuer, parseErr := composite.ParseSLHCertificate(issuerDER, limits)
		if parseErr != nil || issued.VerifySignature(issuer) != nil {
			t.Fatalf("CLI SLH issuer signature: %v", parseErr)
		}
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	privateBlock, _ := pem.Decode(keyPEM)
	if privateBlock == nil || privateBlock.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("CLI key was not encrypted")
	}
	t.Run("kms-flag-local-refusal", func(t *testing.T) {
		testSLHKMSFlagRefusesLocalKey(t, certPath, keyPath, passwordPath)
	})
	parsedPrivate, err := pemutil.Parse(keyPEM, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	x5cKey, ok := parsedPrivate.(*slhdsa.PrivateKey)
	if !ok {
		t.Fatal("issued private key is not SLH")
	}
	x5cAlgorithm, err := jose.SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	x5cSigner, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: x5cAlgorithm,
		Key: compositeProofSigner{
			alg: x5cAlgorithm,
			sign: func(message []byte) ([]byte, error) {
				return x5cKey.Sign(rand.Reader, message,
					slhdsa.SigningOptions{Profile: profile})
			},
		},
	}, new(gojose.SignerOptions).WithHeader(gojose.HeaderKey(jose.X5cInsecureKey),
		[]string{base64.StdEncoding.EncodeToString(block.Bytes),
			base64.StdEncoding.EncodeToString(issuerDER)}))
	if err != nil {
		t.Fatal(err)
	}
	x5cClaims := jose.Claims{
		ID: "slh-cli-x5c-sign", Issuer: "x5c-test", Subject: "x5c.example.invalid",
		Audience:  []string{"https://127.0.0.1/sign#x5c/x5c-test"},
		IssuedAt:  jose.NewNumericDate(time.Now().UTC()),
		NotBefore: jose.NewNumericDate(time.Now().UTC().Add(-time.Second)),
		Expiry:    jose.NewNumericDate(time.Now().UTC().Add(time.Minute)),
	}
	x5cPayload, err := json.Marshal(x5cClaims)
	if err != nil {
		t.Fatal(err)
	}
	x5cSigned, err := x5cSigner.Sign(x5cPayload)
	if err != nil {
		t.Fatal(err)
	}
	x5cOTT, err := x5cSigned.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	x5cSubjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	x5cCSR, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "x5c.example.invalid"},
		DNSNames: []string{"x5c.example.invalid"},
	}, x5cSubjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	x5cBody, err := json.Marshal(map[string]any{
		"csr": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: x5cCSR,
		})),
		"ott": x5cOTT,
	})
	if err != nil {
		t.Fatal(err)
	}
	x5cClient := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()},
	}}
	x5cTrust, err := os.ReadFile(clientTLSRootPath)
	if err != nil || !x5cClient.Transport.(*http.Transport).TLSClientConfig.RootCAs.AppendCertsFromPEM(x5cTrust) {
		t.Fatalf("x5c service TLS root: %v", err)
	}
	legacySign, err := x5cClient.Post(server.URL+"/sign",
		"application/json", bytes.NewReader(x5cBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = legacySign.Body.Close()
	if legacySign.StatusCode != http.StatusUnauthorized {
		t.Fatalf("legacy SLH x5cInsecure Sign returned HTTP %d",
			legacySign.StatusCode)
	}
	x5cProvider, err := a.LoadProvisionerByName("x5c-test")
	if err != nil {
		t.Fatal(err)
	}
	proofInput := api.SLHProofV1ClientInput{
		AuthenticationLeafDER: block.Bytes,
		PresentedDER:          [][]byte{block.Bytes},
		Signer:                x5cKey, Issuer: x5cProvider.GetID(),
		AuthorityID: authorityID, Policy: loaded.EffectiveSLHProofPolicy(),
		DERLimits: limits, Now: time.Now().UTC(),
		Method: http.MethodPost, Parameters: map[string]string{},
	}
	signDigest := sha256.Sum256(x5cCSR)
	signRequest := slhProofV1SignRequest{
		CSR: string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: x5cCSR,
		})),
		Subject: "x5c.example.invalid",
		SANs:    []string{"x5c.example.invalid"},
	}
	signRequest.Confirmation.Fingerprint =
		base64.RawURLEncoding.EncodeToString(signDigest[:])
	proofInput.Request, err = json.Marshal(signRequest)
	if err != nil {
		t.Fatal(err)
	}
	proofInput.Operation, proofInput.Route = "sign", "x509.sign"
	signBody, err := api.BuildSLHProofV1Envelope(proofInput)
	if err != nil {
		t.Fatal(err)
	}
	signResponse, err := x5cClient.Post(server.URL+"/sign",
		api.SLHProofV1MediaType, bytes.NewReader(signBody))
	if err != nil {
		t.Fatal(err)
	}
	signData, readErr := io.ReadAll(io.LimitReader(signResponse.Body, 1<<20))
	_ = signResponse.Body.Close()
	if readErr != nil || signResponse.StatusCode != http.StatusCreated {
		t.Fatalf("SLH proof v1 Sign returned %d: %s",
			signResponse.StatusCode, signData)
	}
	var x5cIssued api.SignResponse
	if err := json.Unmarshal(signData, &x5cIssued); err != nil ||
		x5cIssued.ServerPEM.Certificate == nil {
		t.Fatalf("SLH proof v1 Sign response invalid: %v", err)
	}
	sshSubjectPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshSubjectKey, err := ssh.NewPublicKey(sshSubjectPublic)
	if err != nil {
		t.Fatal(err)
	}
	sshApplication, err := json.Marshal(map[string]any{
		"subject":    "x5c.example.invalid",
		"publicKey":  sshSubjectKey.Marshal(),
		"certType":   "user",
		"keyID":      "x5c.example.invalid",
		"principals": []string{"x5c.example.invalid"},
		"step": map[string]any{"ssh": map[string]any{
			"certType":   "user",
			"keyID":      "x5c.example.invalid",
			"principals": []string{"x5c.example.invalid"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proofInput.Operation, proofInput.Route = "sshSign", "ssh.sign"
	proofInput.Request = sshApplication
	proofInput.Now = time.Now().UTC()
	sshBody, err := api.BuildSLHProofV1Envelope(proofInput)
	if err != nil {
		t.Fatal(err)
	}
	postSSH := func(body []byte) (int, []byte) {
		t.Helper()
		response, err := x5cClient.Post(server.URL+"/ssh/sign",
			api.SLHProofV1MediaType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, data
	}
	sshStatus, sshData := postSSH(sshBody)
	if sshStatus != http.StatusCreated {
		t.Fatalf("SLH proof v1 SSHSign returned %d: %s",
			sshStatus, sshData)
	}
	var issuedSSH api.SSHSignResponse
	if err := json.Unmarshal(sshData, &issuedSSH); err != nil ||
		issuedSSH.Certificate.Certificate == nil {
		t.Fatalf("SLH proof v1 SSHSign response invalid: %v", err)
	}
	sshAuthorityKey, err := ssh.NewPublicKey(sshUserKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	sshChecker := ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool {
		return bytes.Equal(key.Marshal(), sshAuthorityKey.Marshal())
	}}
	if err := sshChecker.CheckCert("x5c.example.invalid",
		issuedSSH.Certificate.Certificate); err != nil {
		t.Fatalf("SLH proof v1 SSH certificate verification: %v", err)
	}
	if replayStatus, _ := postSSH(sshBody); replayStatus != http.StatusUnauthorized {
		t.Fatalf("replayed SLH proof v1 SSH returned %d", replayStatus)
	}
	legacySSH, err := json.Marshal(api.SSHSignRequest{
		PublicKey: sshSubjectKey.Marshal(), OTT: x5cOTT,
		CertType:   provisioner.SSHUserCert,
		KeyID:      "x5c.example.invalid",
		Principals: []string{"x5c.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	legacySSHResponse, err := x5cClient.Post(server.URL+"/ssh/sign",
		"application/json", bytes.NewReader(legacySSH))
	if err != nil {
		t.Fatal(err)
	}
	_ = legacySSHResponse.Body.Close()
	if legacySSHResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("legacy SLH x5cInsecure SSHSign returned %d",
			legacySSHResponse.StatusCode)
	}
	issuedMetadata, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&renewer{}).RenewWithToken(tls.Certificate{
		Certificate: [][]byte{block.Bytes},
	}); err == nil || !strings.Contains(err.Error(), "versioned application proof") {
		t.Fatalf("generic token renewer accepted SLH certificate: %v", err)
	}
	adminProvisionerID := testSLHAdminRealCA(t, slhAdminRealCAInput{
		cliContext: ctx, authority: a, issuedMetadata: issuedMetadata, issued: issued,
		leafDER: block.Bytes, keyPath: keyPath, certPath: certPath,
		passwordPath: passwordPath, clientTLSRootPath: clientTLSRootPath,
		serverURL: server.URL, authorityID: authorityID, loaded: loaded,
		limits: limits, client: x5cClient, textLog: textLog, jsonLog: jsonLog,
	})
	serviceRoots := x509.NewCertPool()
	servicePEM, err := os.ReadFile(clientTLSRootPath)
	if err != nil || !serviceRoots.AppendCertsFromPEM(servicePEM) {
		t.Fatalf("service TLS root: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: serviceRoots},
	}}
	getCRL := func() []byte {
		t.Helper()
		response, err := client.Get(server.URL + "/crl")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("CRL HTTP status %d", response.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	chainOptions := composite.ChainOptions{
		Purpose:   x509.ExtKeyUsageClientAuth,
		DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
		MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	initialCRL := getCRL()
	chainOptions.Time = time.Now()
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{x5cIssued.ServerPEM.Raw}, initialCRL, chainOptions); err != nil {
		t.Fatalf("X5C-issued SLH certificate rejected before revocation: %v", err)
	}
	x5cRevokeClaims := x5cClaims
	x5cRevokeClaims.ID = "slh-cli-x5c-revoke"
	x5cRevokeClaims.Subject = x5cIssued.ServerPEM.SerialNumber.String()
	x5cRevokeClaims.Audience = []string{
		"https://127.0.0.1/revoke#x5c/x5c-test"}
	x5cRevokePayload, err := json.Marshal(x5cRevokeClaims)
	if err != nil {
		t.Fatal(err)
	}
	x5cRevokeSigned, err := x5cSigner.Sign(x5cRevokePayload)
	if err != nil {
		t.Fatal(err)
	}
	x5cRevokeOTT, err := x5cRevokeSigned.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	legacyRevokeBody, err := json.Marshal(map[string]any{
		"serial": x5cRevokeClaims.Subject, "ott": x5cRevokeOTT,
		"passive": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyRevoke, err := x5cClient.Post(server.URL+"/revoke",
		"application/json", bytes.NewReader(legacyRevokeBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = legacyRevoke.Body.Close()
	if legacyRevoke.StatusCode != http.StatusUnauthorized {
		t.Fatalf("legacy SLH x5cInsecure Revoke returned %d",
			legacyRevoke.StatusCode)
	}
	proofInput.Operation, proofInput.Route = "revoke", "x509.revoke"
	proofInput.Request, err = json.Marshal(map[string]any{
		"serial":  x5cIssued.ServerPEM.SerialNumber.String(),
		"passive": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	proofInput.Now = time.Now().UTC()
	revokeBody, err := api.BuildSLHProofV1Envelope(proofInput)
	if err != nil {
		t.Fatal(err)
	}
	revokeResponse, err := x5cClient.Post(server.URL+"/revoke",
		api.SLHProofV1MediaType, bytes.NewReader(revokeBody))
	if err != nil {
		t.Fatal(err)
	}
	revokeData, readErr := io.ReadAll(io.LimitReader(revokeResponse.Body, 4096))
	_ = revokeResponse.Body.Close()
	if readErr != nil || revokeResponse.StatusCode != http.StatusOK {
		t.Fatalf("SLH proof v1 Revoke returned %d: %s",
			revokeResponse.StatusCode, revokeData)
	}
	revokedCRL := getCRL()
	chainOptions.Time = time.Now()
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{x5cIssued.ServerPEM.Raw}, revokedCRL, chainOptions); err == nil {
		t.Fatal("X5C-revoked SLH certificate remained valid")
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{block.Bytes}, chainOptions); err != nil {
		t.Fatalf("issued path without CRL rejected: %v", err)
	}
	chainOptions.Time = time.Now()
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{block.Bytes}, revokedCRL, chainOptions); err != nil {
		t.Fatalf("issued certificate rejected before CLI revocation: %v", err)
	}
	renewedPath := filepath.Join(folder, "renewed.crt")
	renewSet := flag.NewFlagSet("slh-renew", flag.ContinueOnError)
	renewSet.Var(new(cli.StringSlice), "expected-eku", "")
	renewSet.String("password-file", "", "")
	renewSet.String("ca-url", "", "")
	renewSet.String("root", "", "")
	renewSet.String("ca-root", "", "")
	renewSet.String("authority-id", "", "")
	renewSet.String("provisioner-id", "", "")
	renewSet.String("out", "", "")
	renewSet.Bool("force", false, "")
	if err := renewSet.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + adminProvisionerID,
		"--out=" + renewedPath,
		certPath, keyPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := renewCertificateAction(cli.NewContext(cli.NewApp(), renewSet, nil)); err != nil {
		t.Fatalf("CLI SLH renewal: %v", err)
	}
	renewedPEM, err := os.ReadFile(renewedPath)
	if err != nil {
		t.Fatal(err)
	}
	renewedBlock, _ := pem.Decode(renewedPEM)
	if renewedBlock == nil {
		t.Fatal("CLI renewal did not write a certificate")
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{renewedBlock.Bytes}, chainOptions); err != nil {
		t.Fatalf("CLI renewed certificate path: %v", err)
	}
	rekeyedPath := filepath.Join(folder, "rekeyed.crt")
	rekeyedKeyPath := filepath.Join(folder, "rekeyed.key")
	rekeySet := flag.NewFlagSet("slh-rekey", flag.ContinueOnError)
	rekeySet.Var(new(cli.StringSlice), "expected-eku", "")
	rekeySet.String("password-file", "", "")
	rekeySet.String("ca-url", "", "")
	rekeySet.String("root", "", "")
	rekeySet.String("ca-root", "", "")
	rekeySet.String("authority-id", "", "")
	rekeySet.String("provisioner-id", "", "")
	rekeySet.String("out-cert", "", "")
	rekeySet.String("out-key", "", "")
	rekeySet.Bool("force", false, "")
	if err := rekeySet.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + adminProvisionerID,
		"--out-cert=" + rekeyedPath,
		"--out-key=" + rekeyedKeyPath,
		renewedPath, keyPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rekeyCertificateAction(cli.NewContext(cli.NewApp(), rekeySet, nil)); err != nil {
		t.Fatalf("CLI SLH rekey: %v", err)
	}
	rekeyedPEM, err := os.ReadFile(rekeyedPath)
	if err != nil {
		t.Fatal(err)
	}
	rekeyedBlock, _ := pem.Decode(rekeyedPEM)
	if rekeyedBlock == nil {
		t.Fatal("CLI rekey did not write a certificate")
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{rekeyedBlock.Bytes}, chainOptions); err != nil {
		t.Fatalf("CLI rekeyed certificate path: %v", err)
	}
	newKeyPEM, err := os.ReadFile(rekeyedKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	newKeyBlock, _ := pem.Decode(newKeyPEM)
	if newKeyBlock == nil || newKeyBlock.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("CLI rekeyed key was not encrypted")
	}
	t.Run("daemon-real-iterations", func(t *testing.T) {
		testSLHDaemonRealIterations(t, server.URL, clientTLSRootPath,
			issuerPath, passwordPath, renewedPath, keyPath,
			authorityID, adminProvisionerID)
	})
	providedKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	providedKeyPath := writeKey("provided-rekey.key", providedKey)
	providedKeyBefore, err := os.ReadFile(providedKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	providedKeyHash := sha256.Sum256(providedKeyBefore)
	providedCertPath := filepath.Join(folder, "provided-rekey.crt")
	providedSet := flag.NewFlagSet("slh-rekey-provided", flag.ContinueOnError)
	providedSet.Var(new(cli.StringSlice), "expected-eku", "")
	providedSet.String("password-file", "", "")
	providedSet.String("ca-url", "", "")
	providedSet.String("root", "", "")
	providedSet.String("ca-root", "", "")
	providedSet.String("authority-id", "", "")
	providedSet.String("provisioner-id", "", "")
	providedSet.String("out-cert", "", "")
	providedSet.String("private-key", "", "")
	providedSet.Bool("force", false, "")
	if err := providedSet.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + adminProvisionerID,
		"--out-cert=" + providedCertPath,
		"--private-key=" + providedKeyPath,
		"--force",
		renewedPath, keyPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rekeyCertificateAction(cli.NewContext(cli.NewApp(), providedSet, nil)); err != nil {
		t.Fatalf("SLH rekey with existing encrypted key: %v", err)
	}
	providedKeyAfter, err := os.ReadFile(providedKeyPath)
	if err != nil || sha256.Sum256(providedKeyAfter) != providedKeyHash {
		t.Fatalf("existing SLH rekey key was changed: %v", err)
	}
	providedCertPEM, err := os.ReadFile(providedCertPath)
	if err != nil {
		t.Fatal(err)
	}
	providedCertBlock, _ := pem.Decode(providedCertPEM)
	if providedCertBlock == nil {
		t.Fatal("SLH rekey with existing key returned no certificate")
	}
	providedCert, err := composite.ParseSLHCertificate(providedCertBlock.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	providedSPKI, err := slhdsa.MarshalSPKI(providedKey.PublicKey())
	if err != nil || !bytes.Equal(providedCert.SubjectPublicKeyInfoDER(), providedSPKI) {
		t.Fatalf("SLH rekey with existing key bound wrong SPKI: %v", err)
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{providedCertBlock.Bytes}, chainOptions); err != nil {
		t.Fatalf("SLH rekey with existing key path: %v", err)
	}
	duplicateSet := flag.NewFlagSet("slh-rekey-duplicate", flag.ContinueOnError)
	duplicateSet.Var(new(cli.StringSlice), "expected-eku", "")
	duplicateSet.String("private-key", "", "")
	duplicateSet.String("out-key", "", "")
	if err := duplicateSet.Parse([]string{
		"--private-key=" + providedKeyPath,
		"--out-key=" + filepath.Join(folder, "duplicate.key"),
		renewedPath, keyPath,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rekeyCertificateAction(cli.NewContext(cli.NewApp(), duplicateSet, nil)); err == nil {
		t.Fatal("SLH rekey accepted persistent private key duplication")
	}
	if _, err := os.Stat(filepath.Join(folder, "duplicate.key")); !os.IsNotExist(err) {
		t.Fatal("SLH rekey created a duplicate key on refusal")
	}
	if !classicalIssuer {
		type mixedSubject struct {
			name  string
			curve string
			size  int
		}
		subjects := []mixedSubject{
			{name: "Ed25519"},
			{name: "EC", curve: "P-256"},
			{name: "RSA", size: 2048},
		}
		if mldsa.Supported {
			subjects = append(subjects,
				mixedSubject{name: "ML-DSA-44"},
				mixedSubject{name: "ML-DSA-65"},
				mixedSubject{name: "ML-DSA-87"},
			)
		}
		for _, subject := range subjects {
			t.Run("mixed-rekey-"+subject.name, func(t *testing.T) {
				testClassicSubjectRekeyUnderSLH(t, subject.name,
					subject.curve, subject.size, server.URL,
					clientTLSRootPath, issuerPath, passwordPath,
					loaded.GetAudiences().Sign[0], authorityID,
					adminProvisionerID, issuerDER,
					jwtSigner, password)
			})
		}
	}
	testSLHProfileChangeRefusals(t, server.URL, clientTLSRootPath, issuerPath, passwordPath, renewedPath, keyPath, authorityID, adminProvisionerID, password, issuerDER)
	revokeNow := time.Now().UTC()
	revokeClaims := jose.Claims{
		ID: "slh-cli-revoke", Issuer: "test",
		Subject:   issuedMetadata.SerialNumber.String(),
		Audience:  []string{loaded.GetAudiences().Revoke[0]},
		IssuedAt:  jose.NewNumericDate(revokeNow),
		NotBefore: jose.NewNumericDate(revokeNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(revokeNow.Add(time.Minute)),
	}
	revokePayload, err := json.Marshal(revokeClaims)
	if err != nil {
		t.Fatal(err)
	}
	revokeSigned, err := jwtSigner.Sign(revokePayload)
	if err != nil {
		t.Fatal(err)
	}
	revokeOTT, err := revokeSigned.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	revokeSet := flag.NewFlagSet("slh-revoke", flag.ContinueOnError)
	revokeSet.String("token", "", "")
	revokeSet.String("ca-url", "", "")
	revokeSet.String("root", "", "")
	if err := revokeSet.Parse([]string{
		"--token=" + revokeOTT,
		"--ca-url=" + server.URL,
		"--root=" + clientTLSRootPath,
		issuedMetadata.SerialNumber.String(),
	}); err != nil {
		t.Fatal(err)
	}
	assertRecordedRevocation(t, cli.NewContext(cli.NewApp(), revokeSet, nil), issuedMetadata.SerialNumber.String())
	chainOptions.Time = time.Now()
	assertSLHLeafRevoked(t, issuerDER, block.Bytes, renewedBlock.Bytes,
		getCRL(), issuedMetadata.SerialNumber, chainOptions)
	if !classicalIssuer {
		server.Close()
		if err := a.Shutdown(); err != nil {
			t.Fatalf("close online CA before offline cycle: %v", err)
		}
		authorityClosed = true
		command := exec.Command(os.Args[0],
			"-test.run=^TestIssueSLHCertificateOnline$", "-test.count=1")
		command.Env = append(os.Environ(),
			"BIGFOOT_TEST_SLH_OFFLINE_CHILD="+folder)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("offline SLH CLI process failed: %v: %s", err, output)
		}
		chainOptions.Time = time.Now()
		for _, name := range []string{
			"offline-renewed.crt", "offline-rekeyed.crt",
		} {
			encoded, err := os.ReadFile(filepath.Join(folder, name))
			if err != nil {
				t.Fatal(err)
			}
			result, _ := pem.Decode(encoded)
			if result == nil {
				t.Fatalf("offline CLI did not write %s", name)
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
				[][]byte{result.Bytes}, chainOptions); err != nil {
				t.Fatalf("offline CLI result %s has invalid path: %v", name, err)
			}
		}
		rekeyedPEM, err := os.ReadFile(filepath.Join(folder,
			"offline-rekeyed.crt"))
		if err != nil {
			t.Fatal(err)
		}
		rekeyedBlock, _ := pem.Decode(rekeyedPEM)
		rekeyedCertificate, err := composite.ParseSLHCertificate(
			rekeyedBlock.Bytes, limits)
		if err != nil {
			t.Fatal(err)
		}
		rekeyedKeyPEM, err := os.ReadFile(filepath.Join(folder,
			"offline-rekeyed.key"))
		if err != nil {
			t.Fatal(err)
		}
		rekeyedPrivate, err := pemutil.Parse(rekeyedKeyPEM,
			pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		rekeyedSigner, ok := rekeyedPrivate.(*slhdsa.PrivateKey)
		if !ok {
			t.Fatal("offline rekey did not write an SLH private key")
		}
		rekeyedSPKI, err := slhdsa.MarshalSPKI(rekeyedSigner.PublicKey())
		if err != nil || !bytes.Equal(rekeyedSPKI,
			rekeyedCertificate.SubjectPublicKeyInfoDER()) {
			t.Fatalf("offline rekey certificate and key differ: %v", err)
		}
	}
}
