// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/smallstep/nosql/database"
)

func randomSLHProofV1ID(t *testing.T) string {
	t.Helper()
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func TestSLHProofV1HTTPRenewPresented(t *testing.T) {
	testSLHHTTPSignAndRequestBound(t, slhdsa.Profiles()[0], true, false)
}

func TestSLHProofV1HTTPRenewAllProfiles(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			t.Parallel()
			testSLHHTTPSignAndRequestBound(t, profile, false, false)
		})
	}
}

func testSLHProofV1HTTPRenewPresented(t *testing.T, client *http.Client,
	baseURL string, configuration *config.Config, a *authority.Authority,
	oldDER []byte, oldKey crypto.Signer, retainIssuanceRecord bool,
	issuerPath ...[]byte,
) []byte {
	t.Helper()
	old, err := x509.ParseCertificate(oldDER)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := a.LoadProvisionerByCertificate(old)
	if err != nil {
		t.Fatal(err)
	}
	store, ok := a.GetDatabase().(*db.DB)
	if !ok {
		t.Fatal("SLH renewal fixture has no qualified database")
	}
	if !retainIssuanceRecord {
		serial := []byte(old.SerialNumber.String())
		if err := store.Del([]byte("x509_certs"), serial); err != nil &&
			!database.IsErrNotFound(err) {
			t.Fatal(err)
		}
		if err := store.Del([]byte("x509_certs_data"), serial); err != nil &&
			!database.IsErrNotFound(err) {
			t.Fatal(err)
		}
		if _, err := store.GetCertificate(old.SerialNumber.String()); !database.IsErrNotFound(err) {
			t.Fatalf("old certificate remains in the inherited register: %v", err)
		}
	}
	input := SLHProofV1ClientInput{
		AuthenticationLeafDER: oldDER,
		PresentedDER:          append([][]byte{oldDER}, issuerPath...),
		Signer:                oldKey,
		Issuer:                prov.GetID(),
		AuthorityID:           configuration.AuthorityConfig.AuthorityID,
		Operation:             "renew", Method: http.MethodPost, Route: "x509.renew",
		Parameters: map[string]string{}, Request: json.RawMessage(`{}`),
		Policy: configuration.EffectiveSLHProofPolicy(),
		DERLimits: composite.DERLimits{
			MaxBytes: config.MaxConfigurationFileSize,
			MaxDepth: 32, MaxElements: 10000,
		},
		Now: time.Now().UTC(),
	}
	post := func(body []byte, mediaType string) (int, []byte) {
		t.Helper()
		response, err := client.Post(baseURL+"/renew", mediaType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		result, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, result
	}
	body, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(body, "application/json"); status != http.StatusBadRequest {
		t.Fatalf("SLH issuer accepted missing v1 media type: %d", status)
	}
	for _, markers := range [][]string{{"composite-x5c"}, {"composite-x5c", "composite-x5c"}} {
		request, err := http.NewRequest(http.MethodPost, baseURL+"/renew", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", SLHProofV1MediaType)
		request.Header["Bigfoot-Proof"] = markers
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("ambiguous proof returned %d", response.StatusCode)
		}
	}
	status, result := post(body, SLHProofV1MediaType)
	if status != http.StatusCreated {
		parsed, parseErr := parseSLHProofV1Envelope(body,
			slhProofV1LimitsFromPolicy(input.Policy))
		if parseErr != nil {
			t.Fatalf("SLH proof renewal status %d, parser: %v", status, parseErr)
		}
		ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.RenewMethod)
		_, diagnosis := a.RenewSLHWithProofV1(ctx,
			authority.SLHProofV1RenewRequest{
				Proof: parsed.proof, PresentedLeafDER: parsed.certificate,
				IntermediatesDER: parsed.intermediates, Request: parsed.request,
			})
		t.Fatalf("SLH proof renewal status %d: %s; diagnostic: %v", status, result, diagnosis)
	}
	var renewed struct {
		Certificate string `json:"crt"`
	}
	if err := json.Unmarshal(result, &renewed); err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode([]byte(renewed.Certificate))
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" {
		t.Fatal("SLH renewal response has no single certificate")
	}
	oldIndexed, err := store.GetSLHProofCertificate(sha256.Sum256(oldDER), 1<<20)
	if err != nil || oldIndexed == nil ||
		!bytes.Equal(oldIndexed.LeafDER, oldDER) ||
		len(oldIndexed.Chains) == 0 {
		t.Fatalf("presented certificate was not indexed: %v", err)
	}
	for _, path := range oldIndexed.Chains {
		if path.ProvisionerID != prov.GetID() ||
			path.Origin != db.SLHProofLocalCertificate {
			t.Fatalf("presented certificate path has wrong context: %q %q",
				path.Origin, path.ProvisionerID)
		}
	}
	indexed, err := store.GetSLHProofCertificate(sha256.Sum256(block.Bytes), 1<<20)
	if err != nil || indexed == nil || !bytes.Equal(indexed.LeafDER, block.Bytes) ||
		len(indexed.Chains) != 1 ||
		indexed.Chains[0].ProvisionerID != prov.GetID() {
		t.Fatalf("renewed certificate lost its provisioner: %v", err)
	}
	if status, _ := post(body, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("replayed SLH proof renewal returned %d", status)
	}
	input.PresentedDER = nil
	input.Now = time.Now().UTC()
	referencedBody, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(referencedBody) >= len(body) {
		t.Fatalf("fingerprint-only envelope did not remove certificate: %d >= %d",
			len(referencedBody), len(body))
	}
	if t.Name() == "TestSLHProofV1HTTPRenewPresented" ||
		strings.HasPrefix(t.Name(), "TestSLHProofV1HTTPRenewPresented/") {
		limitedResolution := int64(1)
		originalResolution := configuration.AuthorityConfig.SLHProof.MaxResolutionBytes
		configuration.AuthorityConfig.SLHProof.MaxResolutionBytes = &limitedResolution
		if status, _ := post(referencedBody, SLHProofV1MediaType); status != http.StatusInternalServerError {
			t.Fatalf("oversized fingerprint history returned %d", status)
		}
		input.PresentedDER = append([][]byte{oldDER}, issuerPath...)
		input.Now = time.Now().UTC()
		presentedBody, err := BuildSLHProofV1Envelope(input)
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := post(presentedBody, SLHProofV1MediaType); status != http.StatusCreated {
			t.Fatalf("presented proof failed under a low resolution limit: %d", status)
		}
		configuration.AuthorityConfig.SLHProof.MaxResolutionBytes = originalResolution
		input.PresentedDER = nil
		input.Now = time.Now().UTC()
		referencedBody, err = BuildSLHProofV1Envelope(input)
		if err != nil {
			t.Fatal(err)
		}
	}
	if status, _ := post(referencedBody, SLHProofV1MediaType); status != http.StatusCreated {
		t.Fatalf("fingerprint-only SLH renewal returned %d", status)
	}
	if status, _ := post(referencedBody, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("replayed fingerprint-only SLH renewal returned %d", status)
	}
	unknownLeaf := bytes.Clone(oldDER)
	unknownLeaf[len(unknownLeaf)-1] ^= 1
	input.AuthenticationLeafDER = unknownLeaf
	input.Now = time.Now().UTC()
	unknownBody, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(unknownBody, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("unknown fingerprint SLH renewal returned %d", status)
	}
	input.AuthenticationLeafDER = oldDER
	var csrDER, expectedSPKI []byte
	request := &x509.CertificateRequest{Subject: old.Subject}
	switch prior := oldKey.Public().(type) {
	case *slhdsa.PublicKey:
		replacement, keyErr := slhdsa.GenerateKey(rand.Reader, prior.Profile())
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		expectedSPKI, err = slhdsa.MarshalSPKI(replacement.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = composite.CreateSLHCertificateRequest(request, replacement, input.DERLimits)
	case ed25519.PublicKey:
		pub, key, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		expectedSPKI, err = x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = x509.CreateCertificateRequest(rand.Reader, request, key)
	default:
		t.Fatalf("missing replacement fixture for %T", prior)
	}
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDER,
	})
	input.Request, err = json.Marshal(map[string]string{"csr": string(csrPEM)})
	if err != nil {
		t.Fatal(err)
	}
	input.Operation = "rekey"
	input.Route = "x509.rekey"
	input.Now = time.Now().UTC()
	rekeyBody, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	postRekey := func(payload []byte) (int, []byte) {
		t.Helper()
		response, err := client.Post(baseURL+"/rekey", SLHProofV1MediaType,
			bytes.NewReader(payload))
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
	status, data := postRekey(rekeyBody)
	if status != http.StatusCreated {
		t.Fatalf("fingerprint-only SLH rekey returned %d: %s", status, data)
	}
	var rekeyed struct {
		Certificate string `json:"crt"`
	}
	if err := json.Unmarshal(data, &rekeyed); err != nil {
		t.Fatal(err)
	}
	rekeyBlock, rest := pem.Decode([]byte(rekeyed.Certificate))
	if rekeyBlock == nil || len(rest) != 0 {
		t.Fatal("SLH rekey response has no certificate")
	}
	rekeyCert, err := x509.ParseCertificate(rekeyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rekeyCert.RawSubjectPublicKeyInfo, expectedSPKI) {
		t.Fatal("SLH rekey did not bind the replacement CSR key")
	}
	if status, _ := postRekey(rekeyBody); status != http.StatusUnauthorized {
		t.Fatalf("replayed fingerprint-only SLH rekey returned %d", status)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: old.Subject}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherRequest, err := json.Marshal(map[string]string{"csr": string(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: otherCSR}))})
	if err != nil {
		t.Fatal(err)
	}
	input.Now = time.Now().UTC()
	freshRekey, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	changedCSR := bytes.Replace(freshRekey, input.Request, otherRequest, 1)
	if bytes.Equal(changedCSR, freshRekey) {
		t.Fatal("replacement CSR mutation did not change the envelope")
	}
	if status, _ := postRekey(changedCSR); status != http.StatusUnauthorized {
		t.Fatalf("CSR replacement without matching proof returned %d", status)
	}
	if _, isSLH := oldKey.Public().(*slhdsa.PublicKey); isSLH {
		input.Request = otherRequest
		input.Now = time.Now().UTC()
		changedProfile, err := BuildSLHProofV1Envelope(input)
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := postRekey(changedProfile); status != http.StatusForbidden {
			t.Fatalf("signed cross-profile replacement returned %d", status)
		}
	}
	input.Request = json.RawMessage(`{}`)
	input.Operation = "renew"
	input.Route = "x509.renew"
	input.PresentedDER = append([][]byte{oldDER}, issuerPath...)
	input.Now = time.Now().Add(-130 * time.Second)
	withinSkew, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(withinSkew, SLHProofV1MediaType); status != http.StatusCreated {
		t.Fatalf("expired proof within configured skew returned %d", status)
	}
	input.Now = time.Now().UTC()
	freshBody, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	changedRequest := bytes.Replace(freshBody, []byte(`"request":{}`),
		[]byte(`"request":{ }`), 1)
	if bytes.Equal(changedRequest, freshBody) {
		t.Fatal("request mutation did not change the envelope")
	}
	if status, _ := post(changedRequest, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("changed request with signed proof returned %d", status)
	}
	var encoded struct {
		Proof string `json:"proof"`
	}
	freshBody, err = BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(freshBody, &encoded); err != nil {
		t.Fatal(err)
	}
	if encoded.Proof == "" {
		t.Fatal("missing proof in fixture")
	}
	signatureStart := strings.LastIndexByte(encoded.Proof, '.') + 1
	if signatureStart <= 1 || signatureStart >= len(encoded.Proof) {
		t.Fatal("invalid fixture JWS")
	}
	last := encoded.Proof[signatureStart]
	changed := byte('A')
	if last == 'A' {
		changed = 'B'
	}
	badProof := encoded.Proof[:signatureStart] + string(changed) +
		encoded.Proof[signatureStart+1:]
	badSignature := bytes.Replace(freshBody, []byte(encoded.Proof), []byte(badProof), 1)
	if status, _ := post(badSignature, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("tampered signature returned %d", status)
	}
	input.Now = time.Now().Add(-3 * time.Minute)
	expired, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(expired, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("expired proof returned %d", status)
	}
	input.Now = time.Now().UTC()
	input.PresentedDER = [][]byte{oldDER, oldDER}
	invalidPath, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(invalidPath, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("invalid issuer chain returned %d", status)
	}
	input.PresentedDER = append([][]byte{oldDER}, issuerPath...)
	input.Issuer = randomSLHProofV1ID(t)
	wrongIssuer, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(wrongIssuer, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("wrong provisioner proof returned %d", status)
	}
	input.Issuer = prov.GetID()
	input.Operation = "rekey"
	wrongRoute, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(wrongRoute, SLHProofV1MediaType); status != http.StatusUnauthorized {
		t.Fatalf("wrong route proof returned %d", status)
	}
	if strings.Contains(string(result), encoded.Proof) {
		t.Fatal("renewal response contains the bearer proof")
	}
	return body
}
