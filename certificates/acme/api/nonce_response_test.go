// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/smallstep/nosql"
)

func TestBigfootACMEDuplicateNonceReturnsFreshNonce(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "acme.db"))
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
	used, err := adapter.CreateNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteNonce(context.Background(), used); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/acme/test/new-order", nil)
	request = request.WithContext(acme.NewDatabaseContext(request.Context(), adapter))
	response := httptest.NewRecorder()
	addNonce(func(w http.ResponseWriter, r *http.Request) {
		if err := adapter.DeleteNonce(r.Context(), used); err != nil {
			render.Error(w, r, err)
		}
	})(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("HTTP status=%d, want 400", response.Code)
	}
	fresh := acme.Nonce(response.Header().Get("Replay-Nonce"))
	if fresh == "" || fresh == used {
		t.Fatalf("response nonce was not fresh: %q", fresh)
	}
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Type != "urn:ietf:params:acme:error:badNonce" {
		t.Fatalf("problem type=%q", problem.Type)
	}
	if err := adapter.DeleteNonce(context.Background(), fresh); err != nil {
		t.Fatalf("response nonce cannot be used: %v", err)
	}
}

func TestBigfootACMENonceCreationFailureIsStructured(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := acmeNoSQL.New(store)
	if err != nil {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/acme/test/new-order", nil)
	request = request.WithContext(acme.NewDatabaseContext(request.Context(), adapter))
	response := httptest.NewRecorder()
	addNonce(func(http.ResponseWriter, *http.Request) {
		t.Fatal("request passed nonce creation failure")
	})(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP status=%d, want 500", response.Code)
	}
	if response.Header().Get("Replay-Nonce") != "" {
		t.Fatal("response claimed a fresh nonce after nonce creation failed")
	}
	if response.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("Content-Type=%q", response.Header().Get("Content-Type"))
	}
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Type != "urn:ietf:params:acme:error:serverInternal" {
		t.Fatalf("problem type=%q", problem.Type)
	}
}
