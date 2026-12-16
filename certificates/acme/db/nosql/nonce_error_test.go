// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	storage "github.com/smallstep/nosql"
)

func TestNonceStoreFailureRendersACMEServerInternal(t *testing.T) {
	store, err := storage.New("bbolt", filepath.Join(t.TempDir(), "nonce.db"))
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := New(store)
	if err != nil {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	nonce, err := adapter.CreateNonce(context.Background())
	if err != nil {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	err = adapter.DeleteNonce(context.Background(), nonce)
	if err == nil {
		t.Fatal("closed store accepted a nonce")
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/acme/test/new-order", nil)
	render.Error(response, request, err)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP status=%d, want 500", response.Code)
	}
	if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/problem+json") {
		t.Fatalf("Content-Type=%q, want ACME problem", contentType)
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
