// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	bigfootjose "github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	gojose "github.com/go-jose/go-jose/v4"
)

func TestVerifyMTCLifecycleProofBindsRouteAndExactCertificate(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	previousDER := []byte("previous exact MTC DER")
	previous := &x509.Certificate{Raw: previousDER, PublicKey: public}
	csr := []byte("signed new CSR DER")
	request := mtcLifecycleRequest{
		Version: 1, Operation: "renew", PreviousCertificate: previousDER,
	}
	canonical, err := mtcLifecycleCanonicalRequest(csr, request)
	if err != nil {
		t.Fatal(err)
	}
	requestHash := sha256.Sum256(canonical)
	certificateHash := sha256.Sum256(previousDER)
	claims := bigfootjose.SLHProofV1Claims{
		Version: 1, Issuer: "provisioner", Audience: "ca-identity",
		Subject:  base64.RawURLEncoding.EncodeToString(certificateHash[:]),
		IssuedAt: now.Unix(), Expiry: now.Add(time.Minute).Unix(),
		ID:        base64.RawURLEncoding.EncodeToString([]byte("unique-proof-id-01")),
		Operation: "renew", Method: "POST", Route: "acme/finalize-mtc/v1",
		Parameters: map[string]string{
			"accountID": "account", "orderID": "order",
		},
		RequestSHA256: base64.RawURLEncoding.EncodeToString(requestHash[:]),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	options := new(gojose.SignerOptions).WithType(
		bigfootjose.SLHProofV1Type).WithHeader(
		gojose.HeaderKey("x5t#S256"),
		base64.RawURLEncoding.EncodeToString(certificateHash[:]),
	)
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.EdDSA, Key: private,
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	request.Proof, err = signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(candidate mtcLifecycleRequest, csrDER []byte,
		cert *x509.Certificate, caIdentity, provisionerID,
		accountID, orderID string, when time.Time,
	) error {
		_, _, err := verifyMTCLifecycleProof(candidate, csrDER, cert,
			caIdentity, provisionerID, accountID, orderID, when,
			16<<10, 4<<10, 120*time.Second, 0)
		return err
	}
	if err := verify(request, csr, previous, "ca-identity",
		"provisioner", "account", "order", now); err != nil {
		t.Fatalf("signed lifecycle proof refused: %v", err)
	}
	_, replayExpiry, err := verifyMTCLifecycleProof(request, csr,
		previous, "ca-identity", "provisioner", "account", "order",
		now.Add(time.Minute+500*time.Millisecond), 16<<10, 4<<10,
		120*time.Second, time.Second)
	if err != nil || !replayExpiry.Equal(now.Add(time.Minute+time.Second)) {
		t.Fatalf("accepted proof lost its replay retention window: %v, %v",
			replayExpiry, err)
	}
	for name, change := range map[string]func() error{
		"other CSR": func() error {
			return verify(request, []byte("another CSR"), previous,
				"ca-identity", "provisioner", "account", "order", now)
		},
		"other order": func() error {
			return verify(request, csr, previous,
				"ca-identity", "provisioner", "account", "other", now)
		},
		"other account": func() error {
			return verify(request, csr, previous,
				"ca-identity", "provisioner", "other", "order", now)
		},
		"other CA": func() error {
			return verify(request, csr, previous,
				"other CA", "provisioner", "account", "order", now)
		},
		"other provisioner": func() error {
			return verify(request, csr, previous,
				"ca-identity", "other", "account", "order", now)
		},
		"expired": func() error {
			return verify(request, csr, previous,
				"ca-identity", "provisioner", "account", "order",
				now.Add(2*time.Minute))
		},
		"other DER": func() error {
			altered := request
			altered.PreviousCertificate = []byte("another DER")
			return verify(altered, csr, previous,
				"ca-identity", "provisioner", "account", "order", now)
		},
		"other operation": func() error {
			altered := request
			altered.Operation = "rekey"
			return verify(altered, csr, previous,
				"ca-identity", "provisioner", "account", "order", now)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := change(); err == nil {
				t.Fatal("mismatched lifecycle proof accepted")
			}
		})
	}
}
