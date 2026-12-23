// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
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

	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func testSLHProofV1HTTPSSHSign(t *testing.T, client *http.Client,
	baseURL string, configuration *config.Config, a *authority.Authority,
	issuerDER []byte, issuerKey crypto.Signer, profile slhdsa.Profile,
) {
	t.Helper()
	credential, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	authDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(31),
			Subject:      pkix.Name{CommonName: "x5c-ssh-auth"},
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
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]any{
		"subject": "alice", "publicKey": sshPublic.Marshal(),
		"certType": "user", "keyID": "alice",
		"principals": []string{"alice"},
		"step": map[string]any{"ssh": map[string]any{
			"certType": "user", "keyID": "alice",
			"principals": []string{"alice"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := SLHProofV1ClientInput{
		AuthenticationLeafDER: authDER, PresentedDER: [][]byte{authDER},
		Signer: credential, Issuer: provider.GetID(),
		AuthorityID: configuration.AuthorityConfig.AuthorityID,
		Operation:   "sshSign", Method: http.MethodPost, Route: "ssh.sign",
		Parameters: map[string]string{}, Request: request,
		Policy: configuration.EffectiveSLHProofPolicy(),
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		}, Now: now,
	}
	post := func(path string, body []byte) (int, []byte) {
		t.Helper()
		response, err := client.Post(baseURL+path, SLHProofV1MediaType,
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
	body, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	status, data := post("/ssh/sign", body)
	if status != http.StatusCreated {
		parsed, parseErr := parseSLHProofV1Envelope(body,
			slhProofV1LimitsFromPolicy(input.Policy))
		if parseErr != nil {
			t.Fatalf("X5C proof SSH Sign status %d, envelope: %v", status, parseErr)
		}
		_, diagnosis := a.AuthorizeSSHSignWithSLHProofV1(
			provisioner.NewContextWithMethod(context.Background(), provisioner.SSHSignMethod),
			authority.SLHProofV1RenewRequest{
				Proof: parsed.proof, PresentedLeafDER: parsed.certificate,
				IntermediatesDER: parsed.intermediates, Request: parsed.request,
			})
		t.Fatalf("X5C proof SSH Sign returned %d: %s; diagnosis: %v",
			status, data, diagnosis)
	}
	var issued SSHSignResponse
	if err := json.Unmarshal(data, &issued); err != nil ||
		issued.Certificate.Certificate == nil ||
		len(issued.Certificate.ValidPrincipals) != 1 ||
		issued.Certificate.ValidPrincipals[0] != "alice" {
		t.Fatalf("X5C proof SSH response lost principal: %v", err)
	}
	if status, _ := post("/ssh/sign", body); status != http.StatusUnauthorized {
		t.Fatalf("replayed SSH proof returned %d", status)
	}
	input.PresentedDER = nil
	input.Now = time.Now().UTC()
	fingerprintProof, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(fingerprintProof) >= len(body) {
		t.Fatal("fingerprint-only SSH proof is not smaller")
	}
	if status, _ := post("/sign-ssh", fingerprintProof); status != http.StatusNotFound {
		t.Fatalf("removed SSH route returned %d", status)
	}
	if status, _ := post("/ssh/sign", fingerprintProof); status != http.StatusCreated {
		t.Fatalf("SSH signing refused fresh fingerprint-only proof: %d", status)
	}
	addUserPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	addUserSSH, err := ssh.NewPublicKey(addUserPublic)
	if err != nil {
		t.Fatal(err)
	}
	_, identityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "alice"},
			DNSNames: []string{"alice"},
		}, identityKey)
	if err != nil {
		t.Fatal(err)
	}
	completeRequest, err := json.Marshal(map[string]any{
		"subject": "alice", "publicKey": sshPublic.Marshal(),
		"certType": "user", "keyID": "alice",
		"principals":       []string{"alice"},
		"addUserPublicKey": addUserSSH.Marshal(),
		"identityCSR": string(pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: identityDER,
		})),
		"step": map[string]any{"ssh": map[string]any{
			"certType": "user", "keyID": "alice",
			"principals": []string{"alice"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	input.Request = completeRequest
	input.Now = time.Now().UTC()
	completeBody, err := BuildSLHProofV1Envelope(input)
	if err != nil {
		t.Fatal(err)
	}
	status, data = post("/ssh/sign", completeBody)
	if status != http.StatusCreated {
		t.Fatalf("X5C SSH add-user/identity returned %d: %s", status, data)
	}
	var complete SSHSignResponse
	if err := json.Unmarshal(data, &complete); err != nil ||
		complete.Certificate.Certificate == nil ||
		complete.AddUserCertificate == nil ||
		complete.AddUserCertificate.Certificate == nil ||
		len(complete.IdentityCertificate) == 0 {
		t.Fatalf("X5C SSH secondary outputs are missing: %v", err)
	}
	changedRequest := bytes.Replace(body, []byte(`"alice"`), []byte(`"other"`), 1)
	if bytes.Equal(changedRequest, body) {
		t.Fatal("SSH request mutation did not change signed bytes")
	}
	if status, _ := post("/ssh/sign", changedRequest); status != http.StatusUnauthorized {
		t.Fatalf("SSH request mutation returned %d", status)
	}
}
