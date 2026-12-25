// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/sqltest"
)

// Exercise the real ACME nonce middleware and PostgreSQL SERIALIZABLE retry.
// The test trigger aborts exactly the first deletion of this nonce with 40001.
func TestBigfootACMESerializableNonceHTTP(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("no isolated PostgreSQL integration database configured")
	}
	adminDSN := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_ADMIN_DSN")
	if adminDSN == "" {
		t.Skip("test trigger requires the isolated database owner connection")
	}
	isolation := sqltest.Isolation(t, "postgresql", dsn)
	if !strings.EqualFold(isolation, "serializable") {
		t.Skipf("PostgreSQL application isolation is %s; SERIALIZABLE is required", isolation)
	}
	t.Logf("PostgreSQL application isolation=%s", isolation)
	// The application keeps its limited role. Only the test fixture DDL uses
	// the owner connection because PostgreSQL requires table ownership here.
	store, err := nosql.New("postgresql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	adapter, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := adapter.CreateNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	faults := sqltest.AbortNonceOnce(t, adminDSN, string(nonce))
	requestURL := "https://ca.example.test/acme/test/new-order"
	jws := &jose.JSONWebSignature{Signatures: []jose.Signature{{Protected: jose.Header{
		Algorithm: jose.ES256,
		Nonce:     string(nonce),
		KeyID:     "test-account",
		ExtraHeaders: map[jose.HeaderKey]any{
			"url": requestURL,
		},
	}}}}
	handlerCalled := false
	handler := addNonce(validateJWS(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, requestURL, nil)
	ctx := acme.NewDatabaseContext(request.Context(), adapter)
	request = request.WithContext(context.WithValue(ctx, jwsContextKey, jws))
	response := httptest.NewRecorder()
	handler(response, request)
	if response.Code != http.StatusNoContent || !handlerCalled {
		t.Fatalf("first request: status=%d handler=%v body=%s", response.Code, handlerCalled, response.Body.String())
	}
	triggerCalls := faults.Calls()
	if triggerCalls != 2 {
		t.Fatalf("nonce deletion trigger called %d times, want abort and retry", triggerCalls)
	}

	handlerCalled = false
	replay := httptest.NewRecorder()
	handler(replay, request)
	if replay.Code != http.StatusBadRequest || handlerCalled {
		t.Fatalf("replay: status=%d handler=%v", replay.Code, handlerCalled)
	}
	fresh := acme.Nonce(replay.Header().Get("Replay-Nonce"))
	if fresh == "" || fresh == nonce {
		t.Fatal("replay response did not provide a distinct nonce")
	}
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(replay.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Type != "urn:ietf:params:acme:error:badNonce" {
		t.Fatalf("replay problem type=%q", problem.Type)
	}
	if err := adapter.DeleteNonce(context.Background(), fresh); err != nil {
		t.Fatalf("fresh response nonce could not be consumed: %v", err)
	}

	// A persistent serialization abort must be an ACME serverInternal problem.
	// Its transaction rolls back, so the submitted nonce remains available.
	failureNonce, err := adapter.CreateNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	faults.AbortAlways(string(failureNonce))
	jws.Signatures[0].Protected.Nonce = string(failureNonce)
	handlerCalled = false
	exhausted := httptest.NewRecorder()
	handler(exhausted, request)
	if exhausted.Code != http.StatusInternalServerError || handlerCalled {
		t.Fatalf("retry exhaustion: status=%d handler=%v", exhausted.Code, handlerCalled)
	}
	if err := json.Unmarshal(exhausted.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Type != "urn:ietf:params:acme:error:serverInternal" {
		t.Fatalf("retry exhaustion problem type=%q", problem.Type)
	}
	exhaustionNonce := acme.Nonce(exhausted.Header().Get("Replay-Nonce"))
	if exhaustionNonce == "" || exhaustionNonce == failureNonce {
		t.Fatal("retry exhaustion response lacked a distinct fresh nonce")
	}
	if err := adapter.DeleteNonce(context.Background(), exhaustionNonce); err != nil {
		t.Fatalf("fresh exhaustion nonce could not be consumed: %v", err)
	}
	faults.Remove()
	if err := adapter.DeleteNonce(context.Background(), failureNonce); err != nil {
		t.Fatalf("failed transaction consumed its nonce: %v", err)
	}
}
