//go:build go1.27

package mldsa_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func realLifecycleClient(t *testing.T, roots *x509.CertPool,
	leaf, issuer *x509.Certificate, key crypto.Signer) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		RootCAs:    roots,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leaf.Raw, issuer.Raw},
			PrivateKey:  key,
			Leaf:        leaf,
		}},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Timeout: 5 * time.Second, Transport: transport}
}

func realLifecycleRequest(t *testing.T, client *http.Client,
	url string, body []byte) (int, []byte) {
	t.Helper()
	response, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		t.Fatal("lifecycle response is unreadable or exceeds test bound")
	}
	return response.StatusCode, data
}

func realTracedLifecycleRequest(t *testing.T, client *http.Client,
	url string, body []byte) (int, []byte, httptrace.GotConnInfo) {
	t.Helper()
	connections := make(chan httptrace.GotConnInfo, 1)
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		select {
		case connections <- info:
		default:
		}
	}}
	ctx := httptrace.WithClientTrace(t.Context(), trace)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(data) > 1<<20 {
		t.Fatal("traced lifecycle response is unreadable or exceeds test bound")
	}
	select {
	case info := <-connections:
		if info.Conn == nil {
			t.Fatal("traced lifecycle request had no connection")
		}
		return response.StatusCode, data, info
	default:
		t.Fatal("traced lifecycle request had no connection event")
		return 0, nil, httptrace.GotConnInfo{}
	}
}

func realLifecycleCertificate(t *testing.T, body []byte, profile string,
	issuer *x509.Certificate, roots *x509.CertPool) *x509.Certificate {
	t.Helper()
	var result struct {
		Certificate string `json:"crt"`
		Issuer      string `json:"ca"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	leafPEM, _ := pem.Decode([]byte(result.Certificate))
	issuerPEM, _ := pem.Decode([]byte(result.Issuer))
	if leafPEM == nil || issuerPEM == nil || !bytes.Equal(issuerPEM.Bytes, issuer.Raw) {
		t.Fatal("lifecycle response omitted the expected issuer")
	}
	leaf, err := x509.ParseCertificate(leafPEM.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm.String() != profile ||
		leaf.PublicKeyAlgorithm != x509.MLDSA || leaf.CheckSignatureFrom(issuer) != nil {
		t.Fatal("lifecycle response changed the ML-DSA issuer profile")
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: "example.test",
	}); err != nil {
		t.Fatalf("lifecycle chain did not verify: %v", err)
	}
	return leaf
}

func realLifecycleCSR(t *testing.T, key crypto.Signer, corruptSignature ...bool) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"example.test"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(corruptSignature) > 0 && corruptSignature[0] {
		der[len(der)-1] ^= 1
	}
	request, err := json.Marshal(struct {
		CSR string `json:"csr"`
	}{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func verifyRealMLDSALifecycle(t *testing.T, caURL, profile string, roots *x509.CertPool,
	issued, issuer *x509.Certificate, key crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	initialClient := realLifecycleClient(t, roots, issued, issuer, key)
	status, body := realLifecycleRequest(t, initialClient, caURL+"/1.0/renew", nil)
	if status != http.StatusCreated {
		t.Fatalf("real CA renewal status = %d", status)
	}
	renewed := realLifecycleCertificate(t, body, profile, issuer, roots)
	oldPublic, ok := issued.PublicKey.(*mldsa.PublicKey)
	if !ok || !oldPublic.Equal(renewed.PublicKey) ||
		issued.SerialNumber.Cmp(renewed.SerialNumber) == 0 ||
		!bytes.Equal(issued.RawSubject, renewed.RawSubject) ||
		issued.KeyUsage != renewed.KeyUsage ||
		!reflect.DeepEqual(issued.DNSNames, renewed.DNSNames) ||
		!reflect.DeepEqual(issued.ExtKeyUsage, renewed.ExtKeyUsage) {
		t.Fatal("real CA renewal changed the certificate profile or subject key")
	}
	renewedClient := realLifecycleClient(t, roots, renewed, issuer, key)
	otherProfile := "ML-DSA-44"
	if profile == otherProfile {
		otherProfile = "ML-DSA-65"
	}
	wrongKey, err := keyutil.GenerateSigner(otherProfile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	classicKey, err := keyutil.GenerateSigner("EC", "P-256", 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, candidate := range map[string]crypto.Signer{
		"wrong parameter set": wrongKey,
		"classical key":       classicKey,
		"unchanged key":       key,
	} {
		t.Run(name, func(t *testing.T) {
			status, body := realLifecycleRequest(t, renewedClient,
				caURL+"/1.0/rekey", realLifecycleCSR(t, candidate))
			if status < 400 || status >= 500 || bytes.Contains(body, []byte(`"crt"`)) {
				t.Fatalf("incompatible rekey was not refused: status %d", status)
			}
		})
	}
	newKey, err := keyutil.GenerateSigner(profile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	status, body = realLifecycleRequest(t, renewedClient,
		caURL+"/1.0/rekey", realLifecycleCSR(t, newKey, true))
	if status != http.StatusBadRequest || bytes.Contains(body, []byte(`"crt"`)) {
		t.Fatalf("rekey accepted a CSR with an invalid signature: status %d", status)
	}
	status, body = realLifecycleRequest(t, renewedClient,
		caURL+"/1.0/rekey", realLifecycleCSR(t, newKey))
	if status != http.StatusCreated {
		t.Fatalf("real CA rekey status = %d", status)
	}
	rekeyed := realLifecycleCertificate(t, body, profile, issuer, roots)
	newPublic, ok := newKey.Public().(*mldsa.PublicKey)
	if !ok || !newPublic.Equal(rekeyed.PublicKey) ||
		oldPublic.Equal(rekeyed.PublicKey) ||
		renewed.SerialNumber.Cmp(rekeyed.SerialNumber) == 0 ||
		!bytes.Equal(renewed.RawSubject, rekeyed.RawSubject) ||
		!reflect.DeepEqual(renewed.DNSNames, rekeyed.DNSNames) ||
		renewed.KeyUsage != rekeyed.KeyUsage {
		t.Fatal("real CA rekey did not preserve the certificate profile with a new key")
	}
	if len(renewed.SubjectKeyId) != 0 && bytes.Equal(renewed.SubjectKeyId, rekeyed.SubjectKeyId) {
		t.Fatal("real CA rekey retained the previous subject key identifier")
	}
	t.Logf("real CA renewal and rekey %s: PASS", profile)
	return rekeyed, newKey
}
