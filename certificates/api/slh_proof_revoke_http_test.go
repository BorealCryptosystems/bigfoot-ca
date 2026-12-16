// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func testSLHProofV1HTTPRevokeAndCRL(t *testing.T, client *http.Client,
	baseURL string, configuration *config.Config, a *authority.Authority,
	issuerDER []byte, issuerKey crypto.Signer, targetDER []byte,
	profile slhdsa.Profile,
) {
	t.Helper()
	credential, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	authDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(30),
			Subject:      pkix.Name{CommonName: "x5c-proof-auth"},
			NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, issuerDER, credential.PublicKey(), issuerKey,
		composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := a.LoadProvisionerByName("x5c-proof-test")
	if err != nil {
		t.Fatal(err)
	}
	target, err := x509.ParseCertificate(targetDER)
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]any{
		"serial": target.SerialNumber.String(), "reasonCode": 1,
		"reason": "proof v1 test", "passive": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := BuildSLHProofV1Envelope(SLHProofV1ClientInput{
		AuthenticationLeafDER: authDER,
		PresentedDER:          [][]byte{authDER},
		Signer:                credential, Issuer: provider.GetID(),
		AuthorityID: configuration.AuthorityConfig.AuthorityID,
		Operation:   "revoke", Method: http.MethodPost, Route: "x509.revoke",
		Parameters: map[string]string{}, Request: request,
		Policy: configuration.EffectiveSLHProofPolicy(),
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func() (int, []byte) {
		t.Helper()
		response, err := client.Post(baseURL+"/revoke", SLHProofV1MediaType,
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
	status, response := post()
	if status != http.StatusOK {
		t.Fatalf("X5C proof revocation returned %d: %s", status, response)
	}
	status, _ = post()
	if status != http.StatusUnauthorized {
		t.Fatalf("identical X5C proof replay returned %d", status)
	}
	revoked, err := a.IsRevoked(target.SerialNumber.String())
	if err != nil || !revoked {
		t.Fatalf("target was not revoked: %v", err)
	}
	crl, err := a.GetCertificateRevocationList()
	if err != nil || crl == nil || len(crl.Data) == 0 {
		t.Fatalf("X5C revocation did not generate a CRL: %v", err)
	}
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{targetDER}, crl.Data, composite.ChainOptions{
			Time:    time.Now().Add(time.Second),
			Purpose: x509.ExtKeyUsageClientAuth,
			DERLimits: composite.DERLimits{
				MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
			}, MaxCertificates: 2, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}); err == nil {
		t.Fatal("CRL accepted revoked target certificate")
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateSLHCertificateRequest(
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "reference.example.invalid"},
			DNSNames: []string{"reference.example.invalid"},
		}, subjectKey, composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		})
	if err != nil {
		t.Fatal(err)
	}
	signRequest, err := json.Marshal(map[string]any{
		"csr": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csrDER,
		})),
		"subject": "reference.example.invalid",
		"sans":    []string{"reference.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	referenceBody, err := BuildSLHProofV1Envelope(SLHProofV1ClientInput{
		AuthenticationLeafDER: authDER, Signer: credential,
		Issuer:      provider.GetID(),
		AuthorityID: configuration.AuthorityConfig.AuthorityID,
		Operation:   "sign", Method: http.MethodPost, Route: "x509.sign",
		Parameters: map[string]string{}, Request: signRequest,
		Policy: configuration.EffectiveSLHProofPolicy(),
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		}, Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	responseObject, err := client.Post(baseURL+"/sign", SLHProofV1MediaType,
		bytes.NewReader(referenceBody))
	if err != nil {
		t.Fatal(err)
	}
	defer responseObject.Body.Close()
	responseData, err := io.ReadAll(responseObject.Body)
	if err != nil {
		t.Fatal(err)
	}
	if responseObject.StatusCode != http.StatusCreated {
		t.Fatalf("fingerprint-only X5C Sign returned %d: %s",
			responseObject.StatusCode, responseData)
	}
	var signed struct {
		CRT string `json:"crt"`
	}
	if err := json.Unmarshal(responseData, &signed); err != nil {
		t.Fatal(err)
	}
	signedBlock, _ := pem.Decode([]byte(signed.CRT))
	if signedBlock == nil {
		t.Fatal("fingerprint-only X5C Sign has no certificate")
	}
	issued, err := x509.ParseCertificate(signedBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	requested, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || !bytes.Equal(issued.RawSubjectPublicKeyInfo,
		requested.RawSubjectPublicKeyInfo) {
		t.Fatalf("fingerprint-only X5C Sign lost subject SPKI: %v", err)
	}
	if len(referenceBody) >= len(body)+len(signRequest) {
		t.Fatal("fingerprint-only X5C Sign did not omit certificate")
	}
	referenceRevokeRequest, err := json.Marshal(map[string]any{
		"serial": issued.SerialNumber.String(), "reasonCode": 1,
		"reason": "fingerprint-only proof", "passive": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	initialBodyBytes := len(body)
	body, err = BuildSLHProofV1Envelope(SLHProofV1ClientInput{
		AuthenticationLeafDER: authDER, Signer: credential,
		Issuer:      provider.GetID(),
		AuthorityID: configuration.AuthorityConfig.AuthorityID,
		Operation:   "revoke", Method: http.MethodPost, Route: "x509.revoke",
		Parameters: map[string]string{}, Request: referenceRevokeRequest,
		Policy: configuration.EffectiveSLHProofPolicy(),
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		}, Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) >= initialBodyBytes {
		t.Fatal("fingerprint-only X5C Revoke is not smaller")
	}
	if status, data := post(); status != http.StatusOK {
		t.Fatalf("fingerprint-only X5C Revoke returned %d: %s", status, data)
	}
	if status, _ := post(); status != http.StatusUnauthorized {
		t.Fatalf("replayed fingerprint-only X5C Revoke returned %d", status)
	}
	if revoked, err := a.IsRevoked(issued.SerialNumber.String()); err != nil || !revoked {
		t.Fatalf("fingerprint-only X5C Revoke did not persist: %v", err)
	}
}
