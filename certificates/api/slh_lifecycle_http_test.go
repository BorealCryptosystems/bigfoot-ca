// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	gojose "github.com/go-jose/go-jose/v4"
)

type slhHTTPTokenSigner struct {
	key *slhdsa.PrivateKey
	alg jose.SignatureAlgorithm
}

func (signer slhHTTPTokenSigner) Public() *gojose.JSONWebKey { return nil }

func (signer slhHTTPTokenSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{signer.alg}
}

func (signer slhHTTPTokenSigner) SignPayload(payload []byte,
	algorithm gojose.SignatureAlgorithm,
) ([]byte, error) {
	if algorithm != signer.alg {
		return nil, slhdsa.ErrOptions
	}
	return signer.key.Sign(rand.Reader, payload,
		slhdsa.SigningOptions{Profile: signer.key.Profile()})
}

func slhHTTPLifecycleProof(t *testing.T, profile slhdsa.Profile,
	issuerDER, leafDER []byte, key *slhdsa.PrivateKey,
	audience, operation string, csrDER []byte,
) string {
	t.Helper()
	algorithm, err := jose.SLHSignatureAlgorithm(profile)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: algorithm,
		Key:       slhHTTPTokenSigner{key: key, alg: algorithm},
	}, new(gojose.SignerOptions).WithHeader(
		gojose.HeaderKey(jose.X5cInsecureKey),
		[]string{base64.StdEncoding.EncodeToString(leafDER),
			base64.StdEncoding.EncodeToString(issuerDER)},
	))
	if err != nil {
		t.Fatal(err)
	}
	identifier := make([]byte, 16)
	if _, err := rand.Read(identifier); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	claims := struct {
		jose.Claims
		Operation string `json:"operation"`
		CSRHash   string `json:"csr_sha256,omitempty"`
	}{
		Claims: jose.Claims{
			ID:        hex.EncodeToString(identifier),
			Issuer:    "step-ca-client/1.0",
			Subject:   "test.smallstep.com",
			Audience:  []string{audience},
			IssuedAt:  jose.NewNumericDate(now),
			NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
			Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
		},
		Operation: operation,
	}
	if len(csrDER) != 0 {
		digest := sha256.Sum256(csrDER)
		claims.CSRHash = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func assertSLHLegacyCycleRefused(t *testing.T, profile slhdsa.Profile,
	issuerDER, leafDER []byte, key *slhdsa.PrivateKey,
	client *http.Client, baseURL string, configuration *config.Config,
	wantStatus int,
) {
	t.Helper()
	for _, operation := range []struct {
		path     string
		audience string
		name     string
	}{
		{"/renew", configuration.GetAudiences().Renew[0], "renew"},
		{"/rekey", configuration.Audience("/1.0/rekey")[0], "rekey"},
	} {
		token := slhHTTPLifecycleProof(t, profile, issuerDER, leafDER,
			key, operation.audience, operation.name, nil)
		encoded, err := json.Marshal(map[string]string{"token": token})
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Post(baseURL+operation.path, "application/json",
			bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		data, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read legacy refusal: %v / %v", readErr, closeErr)
		}
		if response.StatusCode != wantStatus {
			t.Fatalf("legacy %s returned %d, want %d: %s", operation.name,
				response.StatusCode, wantStatus, data)
		}
	}
}
