// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Exercise two new orders on the same real ACME account. Renewal keeps the
// ML-KEM subject key; certificate rekey submits a newly generated key.
func testPoPCertificateLifecycle(t *testing.T, client *http.Client,
	accountKey *jose.JSONWebKey, nonceURL, accountURL, endpoint, initialOrderID string,
	initial *x509.Certificate, oldKey *mlkem.PrivateKey, profile mlkem.Profile,
	authStore db.AuthDB, acmeDB *acmeNoSQL.DB,
	setKeyAuthorization func(string),
	foreignKey *jose.JSONWebKey, foreignAccountURL string,
) {
	t.Helper()
	previous := initial
	issuedCertificates := []*x509.Certificate{initial}
	initialOrder, err := acmeDB.GetOrder(context.Background(), initialOrderID)
	if err != nil || initialOrder.AccountID == "" {
		t.Fatalf("initial account identity is unavailable: %v", err)
	}
	for step, privateKey := range []*mlkem.PrivateKey{oldKey, nil} {
		if privateKey == nil {
			var err error
			privateKey, err = mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer privateKey.Destroy()
		}
		publicKey, err := privateKey.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		spki, err := mlkem.MarshalSPKI(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(NewOrderRequest{
			Identifiers: []acme.Identifier{
				{Type: acme.IP, Value: "127.0.0.1"},
				{Type: acme.PoP},
			},
			PopKey: base64.RawURLEncoding.EncodeToString(spki),
		})
		if err != nil {
			t.Fatal(err)
		}
		response := signedMTCRequest(t, client, accountKey, nonceURL,
			accountURL, endpoint+"/new-order", payload, "")
		var order acme.Order
		decodeErr := json.NewDecoder(response.Body).Decode(&order)
		response.Body.Close()
		if response.StatusCode != http.StatusCreated || decodeErr != nil ||
			order.ID == "" || order.ID == initialOrderID {
			t.Fatalf("lifecycle order %d: status %d, decode %v", step, response.StatusCode, decodeErr)
		}
		var popChallenge, nameChallenge *acme.Challenge
		for _, authorizationURL := range order.AuthorizationURLs {
			response = signedMTCRequest(t, client, accountKey, nonceURL,
				accountURL, authorizationURL, nil, "")
			var authorization acme.Authorization
			decodeErr = json.NewDecoder(response.Body).Decode(&authorization)
			response.Body.Close()
			if response.StatusCode != http.StatusOK || decodeErr != nil {
				t.Fatalf("lifecycle authorization: %d, %v", response.StatusCode, decodeErr)
			}
			for _, challenge := range authorization.Challenges {
				switch challenge.Type {
				case acme.POP01:
					popChallenge = challenge
				case acme.HTTP01:
					nameChallenge = challenge
				}
			}
		}
		if popChallenge == nil || nameChallenge == nil {
			t.Fatal("lifecycle order lacks PoP or HTTP authorization")
		}
		ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(popChallenge.ChallengeCiphertext)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := popkem.ClientProof(privateKey, ciphertext, payload)
		if err != nil {
			t.Fatal(err)
		}
		proofPayload, err := json.Marshal(struct {
			Proof string `json:"proof"`
		}{Proof: base64.RawURLEncoding.EncodeToString(proof)})
		clear(proof)
		if err != nil {
			t.Fatal(err)
		}
		response = signedMTCRequest(t, client, accountKey, nonceURL,
			accountURL, popChallenge.URL, proofPayload, "")
		var proofResult acme.Challenge
		decodeErr = json.NewDecoder(response.Body).Decode(&proofResult)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil ||
			proofResult.Status != acme.StatusValid {
			t.Fatalf("lifecycle PoP: %d, %v, %s", response.StatusCode, decodeErr, proofResult.Status)
		}
		accountPublic := accountKey.Public()
		keyAuthorization, err := acme.KeyAuthorization(nameChallenge.Token, &accountPublic)
		if err != nil {
			t.Fatal(err)
		}
		setKeyAuthorization(keyAuthorization)
		response = signedMTCRequest(t, client, accountKey, nonceURL,
			accountURL, nameChallenge.URL, []byte(`{}`), "")
		var nameResult acme.Challenge
		decodeErr = json.NewDecoder(response.Body).Decode(&nameResult)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil ||
			nameResult.Status != acme.StatusValid {
			t.Fatalf("lifecycle HTTP-01: %d, %v, %s", response.StatusCode, decodeErr, nameResult.Status)
		}
		response = signedMTCRequest(t, client, accountKey, nonceURL,
			accountURL, order.FinalizeURL, []byte(`{"pop":true}`), "")
		var issued acme.Order
		decodeErr = json.NewDecoder(response.Body).Decode(&issued)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil ||
			issued.Status != acme.StatusValid || issued.CertificateURL == "" {
			t.Fatalf("lifecycle finalize: %d, %v, %s", response.StatusCode, decodeErr, issued.Status)
		}
		response = signedMTCRequest(t, client, accountKey, nonceURL,
			accountURL, issued.CertificateURL, nil, "application/pem-certificate-chain")
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || readErr != nil {
			t.Fatalf("lifecycle certificate: %d, %v", response.StatusCode, readErr)
		}
		block, _ := pem.Decode(body)
		if block == nil {
			t.Fatal("lifecycle certificate has no PEM leaf")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if leaf.SerialNumber.Cmp(previous.SerialNumber) == 0 ||
			!bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) ||
			leaf.KeyUsage != x509.KeyUsageKeyEncipherment {
			t.Fatal("lifecycle did not create a distinct certificate for the selected key")
		}
		if step == 0 && !bytes.Equal(leaf.RawSubjectPublicKeyInfo,
			initial.RawSubjectPublicKeyInfo) || step == 1 && bytes.Equal(
			leaf.RawSubjectPublicKeyInfo, initial.RawSubjectPublicKeyInfo) {
			t.Fatal("renew/rekey key identity is incorrect")
		}
		stored, err := authStore.GetCertificate(leaf.SerialNumber.String())
		if err != nil || stored == nil || !bytes.Equal(stored.Raw, leaf.Raw) {
			t.Fatalf("lifecycle certificate differs from authority store: %v", err)
		}
		acmeCertificate, err := acmeDB.GetCertificateBySerial(
			context.Background(), leaf.SerialNumber.String())
		if err != nil || acmeCertificate.AccountID != initialOrder.AccountID ||
			acmeCertificate.OrderID != order.ID ||
			!bytes.Equal(acmeCertificate.Leaf.Raw, leaf.Raw) {
			t.Fatalf("lifecycle certificate has wrong ACME account, order or DER: %v", err)
		}
		issuedCertificates = append(issuedCertificates, leaf)
		previous = leaf
	}
	// A foreign account without name authorization cannot revoke the leaf.
	revokePayload, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
	}{Certificate: base64.RawURLEncoding.EncodeToString(previous.Raw)})
	if err != nil {
		t.Fatal(err)
	}
	response := signedMTCRequest(t, client, foreignKey, nonceURL,
		foreignAccountURL, endpoint+"/revoke-cert", revokePayload, "")
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign account revoked ML-KEM certificate: %d", response.StatusCode)
	}
	authorizeForeignPoPName(t, client, foreignKey, nonceURL,
		foreignAccountURL, endpoint, setKeyAuthorization)
	response = signedMTCRequest(t, client, foreignKey, nonceURL,
		foreignAccountURL, endpoint+"/revoke-cert", revokePayload, "")
	foreignBody, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || readErr != nil {
		t.Fatalf("name revocation: status=%d read=%v body=%s",
			response.StatusCode, readErr, foreignBody)
	}
	revoked, err := authStore.IsRevoked(previous.SerialNumber.String())
	if err != nil || !revoked {
		t.Fatalf("name-authorized revocation is not durable: %v", err)
	}
	owned := issuedCertificates[len(issuedCertificates)-2]
	ownerPayload, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
	}{Certificate: base64.RawURLEncoding.EncodeToString(owned.Raw)})
	if err != nil {
		t.Fatal(err)
	}
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, endpoint+"/revoke-cert", ownerPayload, "")
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("lifecycle account revocation: %d", response.StatusCode)
	}
	revoked, err = authStore.IsRevoked(owned.SerialNumber.String())
	if err != nil || !revoked {
		t.Fatalf("lifecycle revocation is not durable: %v", err)
	}
	for _, earlier := range issuedCertificates[:len(issuedCertificates)-2] {
		revoked, err := authStore.IsRevoked(earlier.SerialNumber.String())
		if err != nil || revoked {
			t.Fatalf("another certificate was revoked: %v", err)
		}
	}
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, endpoint+"/revoke-cert", revokePayload, "")
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode < http.StatusBadRequest {
		t.Fatalf("duplicate ML-KEM revocation succeeded: %d", response.StatusCode)
	}
}

func authorizeForeignPoPName(t *testing.T, client *http.Client,
	key *jose.JSONWebKey, nonceURL, accountURL, endpoint string,
	setKeyAuthorization func(string),
) {
	t.Helper()
	response := signedMTCRequest(t, client, key, nonceURL, accountURL,
		endpoint+"/new-order",
		[]byte(`{"identifiers":[{"type":"ip","value":"127.0.0.1"}]}`), "")
	var order acme.Order
	decodeErr := json.NewDecoder(response.Body).Decode(&order)
	response.Body.Close()
	if response.StatusCode != http.StatusCreated || decodeErr != nil ||
		len(order.AuthorizationURLs) != 1 {
		t.Fatalf("foreign name order: %d, %v", response.StatusCode, decodeErr)
	}
	response = signedMTCRequest(t, client, key, nonceURL, accountURL,
		order.AuthorizationURLs[0], nil, "")
	var authorization acme.Authorization
	decodeErr = json.NewDecoder(response.Body).Decode(&authorization)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil {
		t.Fatalf("foreign name authorization: %d, %v",
			response.StatusCode, decodeErr)
	}
	var challenge *acme.Challenge
	for _, candidate := range authorization.Challenges {
		if candidate.Type == acme.HTTP01 {
			challenge = candidate
			break
		}
	}
	if challenge == nil {
		t.Fatal("foreign name authorization has no HTTP-01 challenge")
	}
	public := key.Public()
	value, err := acme.KeyAuthorization(challenge.Token, &public)
	if err != nil {
		t.Fatal(err)
	}
	setKeyAuthorization(value)
	response = signedMTCRequest(t, client, key, nonceURL, accountURL,
		challenge.URL, []byte(`{}`), "")
	var result acme.Challenge
	decodeErr = json.NewDecoder(response.Body).Decode(&result)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil ||
		result.Status != acme.StatusValid {
		t.Fatalf("foreign HTTP-01 authorization: %d, %v, %s",
			response.StatusCode, decodeErr, result.Status)
	}
	response = signedMTCRequest(t, client, key, nonceURL, accountURL,
		order.AuthorizationURLs[0], nil, "")
	var validated acme.Authorization
	decodeErr = json.NewDecoder(response.Body).Decode(&validated)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil ||
		validated.Status != acme.StatusValid {
		t.Fatalf("foreign name authorization did not become valid: %d, %v, %s",
			response.StatusCode, decodeErr, validated.Status)
	}
}
