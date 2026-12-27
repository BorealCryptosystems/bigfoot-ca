// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
)

func TestSLHHTTPSignAndRequestBound(t *testing.T) {
	// The v1 renewal matrix exercises issuance for all 24 profiles.
	// Request-size boundaries are independent of the signing profile.
	testSLHHTTPSignAndRequestBound(t, slhdsa.Profiles()[0], false, true)
}

func TestSLHHTTPSignRejectsUnverifiableDNSName(t *testing.T) {
	testSLHHTTPSignWithSubject(t, slhdsa.Profiles()[0],
		false, false, "_bad.example.invalid", http.StatusBadRequest)
}

func TestSLHProofV1OrdinaryLogsHideProof(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			testSLHHTTPSignAndRequestBound(t, slhdsa.Profiles()[0],
				false, false, format)
		})
	}
}

func testSLHHTTPSignAndRequestBound(t *testing.T, profile slhdsa.Profile,
	comprehensiveV1, requestBounds bool, auditFormat ...string,
) {
	testSLHHTTPSignWithSubject(t, profile, comprehensiveV1, requestBounds,
		"test.smallstep.com", http.StatusCreated, auditFormat...)
}

func testSLHHTTPSignWithSubject(t *testing.T, profile slhdsa.Profile,
	comprehensiveV1, requestBounds bool, subjectName string,
	expectedSignStatus int, auditFormat ...string,
) {
	var err error
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	servicePublic, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serviceTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames:  []string{"ca.example.invalid"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	serviceDER, err := x509.CreateCertificate(rand.Reader, serviceTemplate,
		serviceTemplate, servicePublic, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	passwordBytes := make([]byte, 32)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	defer clear(passwordBytes)
	password := base64.RawStdEncoding.EncodeToString(passwordBytes)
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
	writeKey := func(name string, key any) string {
		t.Helper()
		block, err := pemutil.Serialize(key, pemutil.WithPassword([]byte(password)))
		if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			t.Fatalf("key encryption: %v", err)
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
	jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Root: []string{issuerPath}, IntermediateCert: issuerPath,
		IntermediateKey: issuerKeyPath, Address: "127.0.0.1:0",
		ACMEAddress: "127.0.0.1:0", ACMEPublicURL: "https://ca.example.invalid",
		DNSNames: []string{"ca.example.invalid"},
		AuthorityConfig: &config.AuthConfig{
			X509Profile: profile.String(),
			Provisioners: provisioner.List{&provisioner.JWK{
				Type: "JWK", Name: "test", Key: &jose.JSONWebKey{
					Key: jwkPublic, KeyID: "test", Algorithm: string(jose.EdDSA), Use: "sig",
				},
			}},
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
	enableSSHCA := true
	_, sshCAKey, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	cfg.SSH = &config.SSHConfig{UserKey: writeKey("ssh-user.key", sshCAKey)}
	cfg.AuthorityConfig.AuthorityID = randomSLHProofV1ID(t)
	cfg.AuthorityConfig.Provisioners = append(
		cfg.AuthorityConfig.Provisioners, &provisioner.X5C{
			Type: "X5C", Name: "x5c-proof-test",
			Claims: &provisioner.Claims{EnableSSHCA: &enableSSHCA},
			Roots: pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: issuerDER,
			}),
		})
	cfg.AuthorityConfig.Backdate = &provisioner.Duration{}
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{
		ClockSkew: &provisioner.Duration{Duration: 30 * time.Second},
	}
	cfg.Init()
	path := filepath.Join(folder, "ca.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := authority.New(loaded, authority.WithPassword([]byte(password)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Shutdown(); err != nil {
			t.Errorf("close SLH test authority: %v", err)
		}
	})
	if err := a.ConfigureSLHProofHTTP(); err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateCertificateRevocationList(); err != nil {
		t.Fatalf("initial SLH CRL: %v", err)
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
	Route(router)
	var ordinaryLog bytes.Buffer
	var handler http.Handler = router
	if len(auditFormat) != 0 {
		if len(auditFormat) != 1 {
			t.Fatal("one ordinary log format is required")
		}
		options, err := json.Marshal(map[string]string{"format": auditFormat[0]})
		if err != nil {
			t.Fatal(err)
		}
		logger, err := logging.New("slh-proof-v1-test", options)
		if err != nil {
			t.Fatal(err)
		}
		logger.SetOutput(&ordinaryLog)
		handler = logger.Middleware(router)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*identity}}
	server.StartTLS()
	t.Cleanup(server.Close)
	serviceCertificate, err := x509.ParseCertificate(serviceDER)
	if err != nil {
		t.Fatal(err)
	}
	serviceRoots := x509.NewCertPool()
	serviceRoots.AddCert(serviceCertificate)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: serviceRoots, ServerName: "ca.example.invalid",
	}}}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA, Key: jwkPrivate,
	}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	tokenNow := time.Now().UTC()
	claims := jose.Claims{
		ID: "slh-http-sign", Issuer: "test", Subject: subjectName,
		Audience:  []string{loaded.GetAudiences().Sign[0]},
		IssuedAt:  jose.NewNumericDate(tokenNow),
		NotBefore: jose.NewNumericDate(tokenNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(tokenNow.Add(time.Minute)),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tokenObject, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	ott, err := tokenObject.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: subjectName},
		DNSNames: []string{subjectName},
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	post := func(body []byte) (*http.Response, []byte) {
		t.Helper()
		response, err := client.Post(server.URL+"/sign", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response, data
	}
	valid, err := json.Marshal(map[string]string{"csr": string(csrPEM), "ott": ott})
	if err != nil {
		t.Fatal(err)
	}
	response, data := post(valid)
	if response.StatusCode != expectedSignStatus {
		t.Fatalf("sign status %d: %s", response.StatusCode, data)
	}
	if expectedSignStatus != http.StatusCreated {
		return
	}
	var signed struct {
		CRT string `json:"crt"`
	}
	if err := json.Unmarshal(data, &signed); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(signed.CRT))
	if block == nil {
		t.Fatal("missing signed certificate")
	}
	issued, err := composite.ParseSLHCertificate(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := composite.ParseSLHCertificate(issuerDER, limits)
	if err != nil || issued.VerifySignature(issuer) != nil {
		t.Fatalf("issued signature: %v", err)
	}
	issuedMetadata, err := x509.ParseCertificate(issued.RawDER())
	if err != nil {
		t.Fatal(err)
	}
	assertSLHLegacyCycleRefused(t, profile, issuerDER,
		issued.RawDER(), subjectKey, client, server.URL,
		loaded, http.StatusBadRequest)
	var proofEnvelope []byte
	if comprehensiveV1 {
		t.Run("presented", func(t *testing.T) {
			proofEnvelope = testSLHProofV1HTTPRenewPresented(t, client, server.URL,
				loaded, a, issued.RawDER(), subjectKey, false)
		})
	} else {
		proofEnvelope = testSLHProofV1HTTPRenewPresented(t, client, server.URL,
			loaded, a, issued.RawDER(), subjectKey, false)
	}
	if len(auditFormat) != 0 {
		var envelope struct {
			Proof string `json:"proof"`
		}
		if err := json.Unmarshal(proofEnvelope, &envelope); err != nil ||
			envelope.Proof == "" || ordinaryLog.Len() == 0 {
			t.Fatalf("ordinary log audit fixture is invalid: %v", err)
		}
		if strings.Contains(ordinaryLog.String(), envelope.Proof) ||
			bytes.Contains(ordinaryLog.Bytes(), proofEnvelope) {
			t.Fatal("ordinary HTTP log contains the SLH proof")
		}
	}
	if !comprehensiveV1 {
		if requestBounds {
			testSLHHTTPSignRequestBounds(t, post, csrPEM, subjectKey,
				limits, loaded, a)
		} else {
			testSLHProofV1HTTPRevokeAndCRL(t, client, server.URL,
				loaded, a, issuerDER, issuerKey, issued.RawDER(), profile)
			testSLHProofV1HTTPSSHSign(t, client, server.URL,
				loaded, a, issuerDER, issuerKey, profile)
		}
		return
	}
	var provenance []pkix.Extension
	for _, extension := range issuedMetadata.Extensions {
		if extension.Id.Equal(provisioner.StepOIDProvisioner) {
			provenance = append(provenance, extension)
		}
	}
	if len(provenance) != 1 {
		t.Fatal("issued fixture has no unique provisioner extension")
	}
	t.Run("server-auth", func(t *testing.T) {
		// This case varies proof expiry, not certificate expiry. Use the same
		// validity window as the client-auth and unknown-EKU controls below.
		serverAuthDER, err := composite.CreateSLHCertificateFromIssuer(
			&x509.Certificate{
				SerialNumber: big.NewInt(20), Subject: issuedMetadata.Subject,
				DNSNames:  issuedMetadata.DNSNames,
				NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Hour),
				KeyUsage:        x509.KeyUsageDigitalSignature,
				ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				ExtraExtensions: provenance,
			}, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		testSLHProofV1HTTPRenewPresented(t, client, server.URL,
			loaded, a, serverAuthDER, subjectKey, false)
	})
	t.Run("classic-holder", func(t *testing.T) {
		classicPublic, classicKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		classicDER, err := composite.CreateSLHCertificateFromIssuer(
			&x509.Certificate{
				SerialNumber: big.NewInt(21), Subject: issuedMetadata.Subject,
				DNSNames:  issuedMetadata.DNSNames,
				NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Hour),
				KeyUsage:        x509.KeyUsageDigitalSignature,
				ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				ExtraExtensions: provenance,
			}, issuerDER, classicPublic, issuerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		testSLHProofV1HTTPRenewPresented(t, client, server.URL,
			loaded, a, classicDER, classicKey, false)
	})
	t.Run("unknown-eku", func(t *testing.T) {
		unknownEKUDER, err := composite.CreateSLHCertificateFromIssuer(
			&x509.Certificate{
				SerialNumber: big.NewInt(24), Subject: issuedMetadata.Subject,
				DNSNames:  issuedMetadata.DNSNames,
				NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Hour),
				KeyUsage:           x509.KeyUsageDigitalSignature,
				UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4}},
				ExtraExtensions:    provenance,
			}, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		testSLHProofV1HTTPRenewPresented(t, client, server.URL,
			loaded, a, unknownEKUDER, subjectKey, false)
	})
	t.Run("former-issuer", func(t *testing.T) {
		formerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			t.Fatal(err)
		}
		formerIssuerDER, err := composite.CreateSLHCertificateFromIssuer(
			&x509.Certificate{
				SerialNumber: big.NewInt(22),
				Subject:      pkix.Name{CommonName: "former SLH issuer"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(2 * time.Hour),
				IsCA:         true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, issuerDER, formerKey.PublicKey(), issuerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		formerLeafDER, err := composite.CreateSLHCertificateFromIssuer(
			&x509.Certificate{
				SerialNumber: big.NewInt(23), Subject: issuedMetadata.Subject,
				DNSNames:  issuedMetadata.DNSNames,
				NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Hour),
				KeyUsage:        x509.KeyUsageDigitalSignature,
				ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				ExtraExtensions: provenance,
			}, formerIssuerDER, subjectKey.PublicKey(), formerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		testSLHProofV1HTTPRenewPresented(t, client, server.URL,
			loaded, a, formerLeafDER, subjectKey, false, formerIssuerDER)
	})
	t.Run("revoke", func(t *testing.T) {
		testSLHProofV1HTTPRevokeAndCRL(t, client, server.URL,
			loaded, a, issuerDER, issuerKey, issued.RawDER(), profile)
	})
	t.Run("ssh", func(t *testing.T) {
		testSLHProofV1HTTPSSHSign(t, client, server.URL,
			loaded, a, issuerDER, issuerKey, profile)
	})
	return
}

func testSLHHTTPSignRequestBounds(t *testing.T,
	post func([]byte) (*http.Response, []byte), csrPEM []byte,
	subjectKey *slhdsa.PrivateKey, limits composite.DERLimits,
	loaded *config.Config, a *authority.Authority,
) {
	t.Helper()
	invalid, err := json.Marshal(map[string]string{"csr": string(csrPEM), "ott": "invalid"})
	if err != nil {
		t.Fatal(err)
	}
	checkBound := func(limit int64) {
		t.Helper()
		for _, extra := range []int{0, 1} {
			length := int(limit) + extra
			body := append(bytes.Clone(invalid), bytes.Repeat([]byte{' '}, length-len(invalid))...)
			response, data := post(body)
			want := http.StatusUnauthorized
			if extra != 0 {
				want = http.StatusBadRequest
			}
			if response.StatusCode != want {
				t.Fatalf("body size %d status %d: %s", length, response.StatusCode, data)
			}
		}
	}
	checkBound(config.DefaultSLHRequestLimitBytes)
	largeTemplate, err := json.Marshal(map[string]string{
		"csr": string(csrPEM), "ott": "invalid",
		"templateData": string(bytes.Repeat([]byte{'x'}, int(config.DefaultSLHRequestLimitBytes))),
	})
	if err != nil {
		t.Fatal(err)
	}
	response, _ := post(largeTemplate)
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("large template status %d", response.StatusCode)
	}
	largeSANs := make([]string, 6500)
	for i := range largeSANs {
		largeSANs[i] = fmt.Sprintf("node-%04d.example.invalid", i)
	}
	largeCSRDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test.smallstep.com"}, DNSNames: largeSANs,
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	largeName, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: largeCSRDER})),
		"ott": "invalid",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(largeName) <= int(config.DefaultSLHRequestLimitBytes) {
		t.Fatalf("large SAN request unexpectedly fits: %d bytes", len(largeName))
	}
	response, _ = post(largeName)
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("large signed SAN CSR status %d", response.StatusCode)
	}
	customLimit := int64(len(invalid) + 1024)
	loaded.AuthorityConfig.SLHRequestLimitBytes = &customLimit
	if got := a.MaxSLHRequestBytes(); got != customLimit {
		t.Fatalf("configured HTTP limit = %d", got)
	}
	checkBound(customLimit)
}
