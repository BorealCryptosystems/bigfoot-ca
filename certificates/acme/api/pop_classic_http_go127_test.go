// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestK04ClassicHTTPCompletesUnderPoPSaturation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			testPoPRealACMEIssuanceWithHook(t, driver, mlkem.MLKEM512,
				false, false, false, false, false, false,
				checkK04ClassicHTTPUnderPoPSaturation,
				sharedAuthorityFixtureStore)
		})
	}
}

func TestK04ClassicHTTPCompletesWithCorruptPoP(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			testPoPRealACMEIssuanceWithHook(t, driver, mlkem.MLKEM512,
				false, false, false, false, false, false,
				checkK04ClassicHTTPWithCorruptPoP,
				sharedAuthorityFixtureStore)
		})
	}
}

func checkK04ClassicHTTPWithCorruptPoP(t *testing.T,
	client *http.Client, accountKey *jose.JSONWebKey,
	nonceURL, accountURL, endpoint string, database *acmeNoSQL.DB,
	store nosql.DB,
) {
	t.Helper()
	table := []byte("acme_pop_active")
	slot := []byte("0")
	if err := store.Set(table, slot, []byte("corrupt slot")); err != nil {
		t.Fatal(err)
	}
	if err := database.SweepPoPBatch(context.Background(), time.Now(),
		0, 4); err == nil {
		t.Fatal("corrupt PoP slot was not diagnosed")
	}
	runK04ClassicHTTPCycle(t, client, accountKey, nonceURL,
		accountURL, endpoint)
	got, err := store.Get(table, slot)
	if err != nil || string(got) != "corrupt slot" {
		t.Fatalf("classic cycle changed corrupt PoP state: %v", err)
	}
	if err := store.Del(table, slot); err != nil {
		t.Fatal(err)
	}
	if err := database.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatalf("PoP did not reopen after removing test corruption: %v", err)
	}
}

func checkK04ClassicHTTPUnderPoPSaturation(t *testing.T,
	client *http.Client, accountKey *jose.JSONWebKey,
	nonceURL, accountURL, endpoint string, database *acmeNoSQL.DB,
	_ nosql.DB,
) {
	t.Helper()
	var popOrderIDs []string
	var lastPayload []byte
	for index := 0; index < 4; index++ {
		key, err := mlkem.Generate(mlkem.MLKEM512)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey()
		key.Destroy()
		if err != nil {
			t.Fatal(err)
		}
		spki, err := mlkem.MarshalSPKI(public)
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
		lastPayload = payload
		response := signedMTCRequest(t, client, accountKey,
			nonceURL, accountURL, endpoint+"/new-order", payload, "")
		var order acme.Order
		decodeErr := json.NewDecoder(response.Body).Decode(&order)
		response.Body.Close()
		if response.StatusCode != http.StatusCreated || decodeErr != nil ||
			order.ID == "" {
			t.Fatalf("PoP capacity setup %d: HTTP %d, %v",
				index, response.StatusCode, decodeErr)
		}
		popOrderIDs = append(popOrderIDs, order.ID)
	}
	refused := signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, endpoint+"/new-order", lastPayload, "")
	refusalBody, err := io.ReadAll(refused.Body)
	refused.Body.Close()
	var problem acme.Error
	decodeErr := json.Unmarshal(refusalBody, &problem)
	// ACME deliberately hides internal details from clients. The PoP store
	// diagnoses capacity internally while the route returns serverInternal.
	if err != nil || decodeErr != nil ||
		refused.StatusCode != http.StatusInternalServerError ||
		problem.Type != "urn:ietf:params:acme:error:serverInternal" {
		t.Fatalf("PoP saturation did not fail closed over HTTP: %d, %v, %q",
			refused.StatusCode, err, refusalBody)
	}
	for _, orderID := range popOrderIDs {
		order, err := database.GetOrder(context.Background(), orderID)
		if err != nil || order.Status != acme.StatusPending || order.PoP == nil {
			t.Fatalf("active PoP order changed after saturation: %v", err)
		}
	}
	runK04ClassicHTTPCycle(t, client, accountKey, nonceURL,
		accountURL, endpoint)
	if err := database.SweepPoPBatch(context.Background(),
		time.Now().Add(30*24*time.Hour), 0, 4); err != nil {
		t.Fatalf("temporary PoP capacity was not released: %v", err)
	}
	for _, orderID := range popOrderIDs {
		order, err := database.GetOrder(context.Background(), orderID)
		if err != nil || order.Status != acme.StatusInvalid {
			t.Fatalf("expired PoP order retained capacity: %v", err)
		}
	}
}

func runK04ClassicHTTPCycle(t *testing.T, client *http.Client,
	accountKey *jose.JSONWebKey, nonceURL, accountURL, endpoint string,
) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}},
		private)
	if err != nil {
		t.Fatal(err)
	}
	runClassicHTTPOrder(t, client, accountKey, nonceURL, accountURL, endpoint, csrDER)
}

func runClassicHTTPOrder(t *testing.T, client *http.Client, accountKey *jose.JSONWebKey,
	nonceURL, accountURL, endpoint string, csrDER []byte,
) (string, []byte) {
	t.Helper()
	classicPayload := []byte(`{"identifiers":[{"type":"ip","value":"127.0.0.1"}]}`)
	response := signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, endpoint+"/new-order", classicPayload, "")
	var order acme.Order
	decodeErr := json.NewDecoder(response.Body).Decode(&order)
	response.Body.Close()
	if response.StatusCode != http.StatusCreated || decodeErr != nil ||
		order.ID == "" || order.PoP != nil || len(order.AuthorizationURLs) != 1 {
		t.Fatalf("classic HTTP order: %d, %v",
			response.StatusCode, decodeErr)
	}
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, order.AuthorizationURLs[0], nil, "")
	var authz acme.Authorization
	decodeErr = json.NewDecoder(response.Body).Decode(&authz)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil {
		t.Fatalf("classic authorization: %d, %v",
			response.StatusCode, decodeErr)
	}
	var challenge *acme.Challenge
	for _, candidate := range authz.Challenges {
		if candidate.Type == acme.HTTP01 {
			challenge = candidate
			break
		}
	}
	if challenge == nil {
		t.Fatal("classic HTTP-01 challenge is unavailable")
	}
	publicAccount := accountKey.Public()
	keyAuthorization, err := acme.KeyAuthorization(challenge.Token,
		&publicAccount)
	if err != nil {
		t.Fatal(err)
	}
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		_ *http.Request,
	) {
		_, _ = io.WriteString(w, keyAuthorization)
	}))
	defer responder.Close()
	address := strings.TrimPrefix(responder.URL, "http://")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	previousPort := acme.InsecurePortHTTP01
	acme.InsecurePortHTTP01, err = strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { acme.InsecurePortHTTP01 = previousPort }()
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, challenge.URL, []byte(`{}`), "")
	var result acme.Challenge
	decodeErr = json.NewDecoder(response.Body).Decode(&result)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil ||
		result.Status != acme.StatusValid {
		t.Fatalf("classic HTTP-01: %d, %v, %s",
			response.StatusCode, decodeErr, result.Status)
	}
	finalizePayload, err := json.Marshal(FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		t.Fatal(err)
	}
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, order.FinalizeURL, finalizePayload, "")
	var issued acme.Order
	decodeErr = json.NewDecoder(response.Body).Decode(&issued)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil ||
		issued.Status != acme.StatusValid || issued.CertificateURL == "" {
		t.Fatalf("classic certificate: %d, %v, %s",
			response.StatusCode, decodeErr, issued.Status)
	}
	response = signedMTCRequest(t, client, accountKey, nonceURL,
		accountURL, issued.CertificateURL, nil,
		"application/pem-certificate-chain")
	bundle, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || readErr != nil || len(bundle) == 0 {
		t.Fatalf("classic certificate retrieval: %d, %v",
			response.StatusCode, readErr)
	}
	return order.ID, bundle
}
