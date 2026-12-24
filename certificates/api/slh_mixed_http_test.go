// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
)

func TestSLHHTTPSubjectUnderClassicalCA(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuers := []struct {
		name    string
		profile string
		key     crypto.Signer
	}{
		{"Ed25519", "classic", edKey},
		{"ECDSA-P256", "classic", ecKey},
		{"RSA-2048", "classic", rsaKey},
	}
	if mldsa.Supported {
		for _, alg := range []struct {
			name   string
			params mldsa.Parameters
		}{
			{"ML-DSA-44", mldsa.MLDSA44()},
			{"ML-DSA-65", mldsa.MLDSA65()},
			{"ML-DSA-87", mldsa.MLDSA87()},
		} {
			key, err := mldsa.GenerateKey(alg.params)
			if err != nil {
				t.Fatal(err)
			}
			issuers = append(issuers, struct {
				name    string
				profile string
				key     crypto.Signer
			}{alg.name, alg.name, key})
		}
	}
	for _, issuer := range issuers {
		t.Run(issuer.name, func(t *testing.T) {
			testSLHHTTPSubjectUnderIssuer(t, issuer.key, issuer.profile, true)
		})
	}
}

func TestSLHHTTPSubjectUnderClassicalCAWithoutProofV1(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testSLHHTTPSubjectUnderIssuer(t, key, "classic", false)
}

func testSLHHTTPSubjectUnderIssuer(t *testing.T,
	issuerKey crypto.Signer, issuerProfile string, proofV1 bool,
) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	limit := config.DefaultSLHRequestLimitBytes
	now := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "classic issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, issuerKey.Public(), issuerKey)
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
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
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
		if err != nil || block == nil ||
			block.Type != "ENCRYPTED PRIVATE KEY" && !x509.IsEncryptedPEMBlock(block) {
			t.Fatalf("key encryption failed: %v", err)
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
			X509Profile: issuerProfile,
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
	if proofV1 {
		cfg.AuthorityConfig.AuthorityID = randomSLHProofV1ID(t)
		if capability.IsMLDSA(issuerProfile) {
			cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.X5C{
				Type: "X5C", Name: "mixed-holder", Roots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER}),
				SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{profile.String()}},
			})
		}

		cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{
			Enabled:   true,
			ClockSkew: &provisioner.Duration{Duration: 30 * time.Second},
		}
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
	t.Cleanup(func() { _ = a.Shutdown() })
	if proofV1 {
		if err := a.ConfigureSLHProofHTTP(); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.GenerateCertificateRevocationList(); err != nil {
		t.Fatalf("initial classical CRL: %v", err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), a)))
		})
	})
	Route(router)
	server := httptest.NewUnstartedServer(router)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{serviceDER}, PrivateKey: serviceKey,
	}}}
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
	if _, ok := issuerKey.(ed25519.PrivateKey); ok {
		testSLHLifecycleRealHTTPResource(t, client, server.URL)
	}
	tokenSigner, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA, Key: jwkPrivate,
	}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	makeOTT := func(id string) string {
		t.Helper()
		now := time.Now().UTC()
		claims := jose.Claims{
			ID: id, Issuer: "test", Subject: "test.smallstep.com",
			Audience:  []string{loaded.GetAudiences().Sign[0]},
			IssuedAt:  jose.NewNumericDate(now),
			NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
			Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		object, err := tokenSigner.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		ott, err := object.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return ott
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "test.smallstep.com"},
		DNSNames: []string{"test.smallstep.com"},
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	postSign := func(body []byte) (int, []byte) {
		t.Helper()
		response, err := client.Post(server.URL+"/sign", "application/json",
			bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, data
	}
	valid, err := json.Marshal(map[string]string{
		"csr": string(csrPEM), "ott": makeOTT("slh-mixed-sign"),
	})
	if err != nil {
		t.Fatal(err)
	}
	status, data := postSign(valid)
	if status != http.StatusCreated {
		t.Fatalf("mixed sign status %d: %s", status, data)
	}
	var signed struct {
		CRT string `json:"crt"`
	}
	if err := json.Unmarshal(data, &signed); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(signed.CRT))
	if block == nil {
		t.Fatal("missing mixed signed certificate")
	}
	options := composite.ChainOptions{
		Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
		DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
		MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{block.Bytes}, options); err != nil {
		t.Fatalf("mixed HTTP certificate path: %v", err)
	}
	if proofV1 && capability.IsMLDSA(issuerProfile) {
		t.Run("holder", func(t *testing.T) {
			credential, err := slhdsa.GenerateKey(rand.Reader, profile)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().UTC()
			authDER, err := composite.CreateSLHSubjectCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "x5c-client"},
				NotBefore: start.Add(-time.Minute), NotAfter: start.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}, issuerDER, credential.PublicKey(), issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			provider, err := a.LoadProvisionerByName("mixed-holder")
			if err != nil {
				t.Fatal(err)
			}
			request, err := json.Marshal(map[string]any{"subject": "test.smallstep.com", "sans": []string{"test.smallstep.com"}, "csr": string(csrPEM)})
			if err != nil {
				t.Fatal(err)
			}
			body, err := BuildSLHProofV1Envelope(SLHProofV1ClientInput{
				AuthenticationLeafDER: authDER, PresentedDER: [][]byte{authDER},
				Signer: credential, Issuer: provider.GetID(), AuthorityID: loaded.AuthorityConfig.AuthorityID,
				Operation: "sign", Method: http.MethodPost, Route: "x509.sign",
				Parameters: map[string]string{}, Request: request, Policy: loaded.EffectiveSLHProofPolicy(), DERLimits: limits, Now: start,
			})
			if err != nil {
				t.Fatal(err)
			}
			execute := func() *http.Response {
				response, err := client.Post(server.URL+"/sign", SLHProofV1MediaType, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { response.Body.Close() })
				return response
			}
			response := execute()
			if response.StatusCode != http.StatusCreated {
				t.Fatalf("X5C status %d", response.StatusCode)
			}
			var receipt struct {
				CRT string `json:"crt"`
			}
			if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&receipt); err != nil {
				t.Fatal(err)
			}
			leaf, rest := pem.Decode([]byte(receipt.CRT))
			if leaf == nil || len(rest) != 0 || bytes.Equal(leaf.Bytes, block.Bytes) {
				t.Fatal("incorrect X5C certificate")
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER, [][]byte{leaf.Bytes}, options); err != nil {
				t.Fatal(err)
			}
			if repeat := execute(); repeat.StatusCode < 400 || repeat.StatusCode >= 500 {
				t.Fatalf("X5C replay status %d", repeat.StatusCode)
			}
		})
	}
	goLeaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	goIssuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := goLeaf.CheckSignatureFrom(goIssuer); err != nil {
		t.Fatalf("classical issuer signature over SLH subject: %v", err)
	}
	if !proofV1 {
		assertSLHLegacyCycleRefused(t, profile, issuerDER, block.Bytes,
			subjectKey, client, server.URL, loaded, http.StatusBadRequest)
		return
	}
	assertSLHLegacyCycleRefused(t, profile, issuerDER, block.Bytes,
		subjectKey, client, server.URL, loaded, http.StatusBadRequest)
	testSLHProofV1HTTPRenewPresented(t, client, server.URL,
		loaded, a, block.Bytes, subjectKey, true)
	getCRL := func() []byte {
		t.Helper()
		response, err := client.Get(server.URL + "/crl")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("classical CRL status %d: %v", response.StatusCode, err)
		}
		return data
	}
	initialCRL := getCRL()
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{block.Bytes}, initialCRL, options); err != nil {
		t.Fatalf("classical CRL refused mixed leaf: %v", err)
	}
	revokeNow := time.Now().UTC()
	revokeClaims := jose.Claims{
		ID: "slh-mixed-revoke", Issuer: "test",
		Subject:   goLeaf.SerialNumber.String(),
		Audience:  []string{loaded.GetAudiences().Revoke[0]},
		IssuedAt:  jose.NewNumericDate(revokeNow),
		NotBefore: jose.NewNumericDate(revokeNow.Add(-time.Second)),
		Expiry:    jose.NewNumericDate(revokeNow.Add(time.Minute)),
	}
	revokePayload, err := json.Marshal(revokeClaims)
	if err != nil {
		t.Fatal(err)
	}
	revokeObject, err := tokenSigner.Sign(revokePayload)
	if err != nil {
		t.Fatal(err)
	}
	revokeOTT, err := revokeObject.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	revokeBody, err := json.Marshal(map[string]any{
		"serial": goLeaf.SerialNumber.String(), "ott": revokeOTT,
		"passive": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	revokeResponse, err := client.Post(server.URL+"/revoke",
		"application/json", bytes.NewReader(revokeBody))
	if err != nil {
		t.Fatal(err)
	}
	revokeData, readErr := io.ReadAll(revokeResponse.Body)
	closeErr := revokeResponse.Body.Close()
	if readErr != nil || closeErr != nil || revokeResponse.StatusCode != http.StatusOK {
		t.Fatalf("mixed revoke status %d: read=%v close=%v body=%s",
			revokeResponse.StatusCode, readErr, closeErr, revokeData)
	}
	options.Time = time.Now()
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{block.Bytes}, getCRL(), options); err == nil {
		t.Fatal("revoked mixed leaf accepted with classical CRL")
	}
	late, err := json.Marshal(struct {
		Pad string `json:"pad"`
		CSR string `json:"csr"`
		OTT string `json:"ott"`
	}{Pad: string(bytes.Repeat([]byte{'x'}, int(limit))),
		CSR: string(csrPEM), OTT: makeOTT("slh-mixed-oversized")})
	if err != nil {
		t.Fatal(err)
	}
	status, _ = postSign(late)
	if status == http.StatusCreated {
		t.Fatal("oversized late SLH CSR reached classical issuance")
	}
	classicalCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "test.smallstep.com"},
			DNSNames: []string{"test.smallstep.com"},
		}, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	classicalBody, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: classicalCSR,
		})),
		"ott": makeOTT("classic-large-sign"),
	})
	if err != nil {
		t.Fatal(err)
	}
	classicalBody = append(classicalBody,
		bytes.Repeat([]byte{' '}, int(limit)-len(classicalBody)+1)...)
	status, data = postSign(classicalBody)
	if status != http.StatusCreated {
		t.Fatalf("inherited classical large request status %d: %s", status, data)
	}
}
