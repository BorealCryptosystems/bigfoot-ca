// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/smallstep/nosql"
)

func newEABAdminTestStore(t *testing.T) acme.DB {
	t.Helper()
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "eab.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := raw.Close(); err != nil {
			t.Errorf("close EAB admin store: %v", err)
		}
	})
	store, err := acmeNoSQL.New(raw)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func eabAdminTestContext(store acme.DB, actor *linkedca.Admin,
	provisionerID string,
) context.Context {
	ctx := context.Background()
	ctx = linkedca.NewContextWithAdmin(ctx, actor)
	ctx = linkedca.NewContextWithProvisioner(ctx,
		&linkedca.Provisioner{
			Id: provisionerID, Name: "acme",
			Details: &linkedca.ProvisionerDetails{
				Data: &linkedca.ProvisionerDetails_ACME{
					ACME: &linkedca.ACMEProvisioner{RequireEab: true},
				},
			},
		})
	return acme.NewDatabaseContext(ctx, store)
}

func callEABAdmin(t *testing.T, handler http.HandlerFunc, ctx context.Context,
	method, path, body string, params map[string]string,
) (int, http.Header, []byte) {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	route := chi.NewRouteContext()
	for key, value := range params {
		route.URLParams.Add(key, value)
	}
	ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	handler(response, request)
	result := response.Result()
	defer result.Body.Close()
	data, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatal(err)
	}
	return result.StatusCode, result.Header, data
}

func TestEABAdminCreateListGetDeleteHidesSecret(t *testing.T) {
	store := newEABAdminTestStore(t)
	ctx := eabAdminTestContext(store, &linkedca.Admin{
		Type: linkedca.Admin_ADMIN, ProvisionerId: "provisioner",
	}, "provisioner")
	handler := NewACMEAdminResponder()
	status, headers, body := callEABAdmin(t,
		handler.CreateExternalAccountKey, ctx, http.MethodPost,
		"/admin/acme/eab/acme", `{"reference":"ref-one"}`, nil)
	if status != http.StatusCreated || headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("EAB creation failed: %d %s", status, body)
	}
	var created linkedca.EABKey
	if err := protojson.Unmarshal(body, &created); err != nil ||
		created.GetId() == "" || len(created.GetHmacKey()) != 32 ||
		created.GetBoundAt() != nil {
		t.Fatalf("created EAB response is invalid: %v", err)
	}
	secret := base64.StdEncoding.EncodeToString(created.GetHmacKey())
	status, _, body = callEABAdmin(t, handler.GetExternalAccountKeys,
		ctx, http.MethodGet, "/admin/acme/eab/acme/ref-one", "",
		map[string]string{"reference": "ref-one"})
	if status != http.StatusOK || strings.Contains(string(body), secret) {
		t.Fatalf("EAB reference lookup leaked secret: %d %s", status, body)
	}
	var looked linkedca.EABKey
	if err := protojson.Unmarshal(body, &looked); err != nil ||
		looked.GetId() != created.GetId() || len(looked.GetHmacKey()) != 0 {
		t.Fatalf("EAB reference lookup differs: %v", err)
	}
	status, _, body = callEABAdmin(t,
		handler.CreateExternalAccountKey, ctx, http.MethodPost,
		"/admin/acme/eab/acme", `{"reference":"ref-two"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("second EAB creation failed: %d %s", status, body)
	}
	status, _, body = callEABAdmin(t, handler.GetExternalAccountKeys,
		ctx, http.MethodGet, "/admin/acme/eab/acme?limit=1", "", nil)
	if status != http.StatusOK || strings.Contains(string(body), secret) {
		t.Fatalf("EAB list leaked secret: %d %s", status, body)
	}
	var page GetExternalAccountKeysResponse
	if err := json.Unmarshal(body, &page); err != nil ||
		len(page.EAKs) != 1 || page.NextCursor == "" ||
		len(page.EAKs[0].GetHmacKey()) != 0 {
		t.Fatalf("EAB first page differs: %v", err)
	}
	status, _, body = callEABAdmin(t, handler.GetExternalAccountKeys,
		ctx, http.MethodGet,
		"/admin/acme/eab/acme?limit=1&cursor="+page.NextCursor, "", nil)
	if status != http.StatusOK {
		t.Fatalf("EAB next page failed: %d %s", status, body)
	}
	if err := json.Unmarshal(body, &page); err != nil ||
		len(page.EAKs) != 1 || page.NextCursor != "" {
		t.Fatalf("EAB final page differs: %v", err)
	}
	status, _, body = callEABAdmin(t, handler.DeleteExternalAccountKey,
		ctx, http.MethodDelete, "/admin/acme/eab/acme/"+created.Id, "",
		map[string]string{"id": created.Id})
	if status != http.StatusOK || strings.Contains(string(body), secret) {
		t.Fatalf("EAB deletion failed or leaked secret: %d %s", status, body)
	}
	status, _, _ = callEABAdmin(t, handler.GetExternalAccountKeys,
		ctx, http.MethodGet, "/admin/acme/eab/acme/ref-one", "",
		map[string]string{"reference": "ref-one"})
	if status != http.StatusNotFound {
		t.Fatalf("deleted EAB key remained visible: %d", status)
	}
}

func TestEABAdminRejectsCrossProvisionerAndMalformedRequests(t *testing.T) {
	store := newEABAdminTestStore(t)
	responder := NewACMEAdminResponder()
	ordinary := eabAdminTestContext(store, &linkedca.Admin{
		Type: linkedca.Admin_ADMIN, ProvisionerId: "other",
	}, "provisioner")
	status, _, _ := callEABAdmin(t, responder.CreateExternalAccountKey,
		ordinary, http.MethodPost, "/admin/acme/eab/acme", `{}`, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("cross-provisioner admin was accepted: %d", status)
	}
	super := eabAdminTestContext(store, &linkedca.Admin{
		Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: "other",
	}, "provisioner")
	for _, body := range []string{
		`{"reference":"x","unknown":1}`,
		`{"reference":"x"}{"reference":"y"}`,
		strings.Repeat("x", maxEABAdminBodyBytes+1),
	} {
		status, _, _ := callEABAdmin(t,
			responder.CreateExternalAccountKey, super, http.MethodPost,
			"/admin/acme/eab/acme", body, nil)
		if status != http.StatusBadRequest {
			t.Fatalf("malformed EAB request was accepted: %d", status)
		}
	}
	status, _, _ = callEABAdmin(t, responder.GetExternalAccountKeys,
		super, http.MethodGet, "/admin/acme/eab/acme?limit=101", "", nil)
	if status != http.StatusBadRequest {
		t.Fatalf("oversized EAB page was accepted: %d", status)
	}
	status, _, createdBody := callEABAdmin(t, responder.CreateExternalAccountKey,
		super, http.MethodPost, "/admin/acme/eab/acme",
		`{"reference":"shared"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("super admin could not create EAB key: %d", status)
	}
	var created linkedca.EABKey
	if err := protojson.Unmarshal(createdBody, &created); err != nil ||
		created.Id == "" {
		t.Fatalf("created EAB key is invalid: %v", err)
	}
	otherProvisioner := eabAdminTestContext(store, &linkedca.Admin{
		Type: linkedca.Admin_SUPER_ADMIN,
	}, "other")
	status, _, _ = callEABAdmin(t, responder.DeleteExternalAccountKey,
		otherProvisioner, http.MethodDelete,
		"/admin/acme/eab/other/"+created.Id, "",
		map[string]string{"id": created.Id})
	if status != http.StatusNotFound {
		t.Fatalf("cross-provisioner EAB deletion disclosed a key: %d", status)
	}
	if key, err := store.GetExternalAccountKey(context.Background(),
		"provisioner", created.Id); err != nil || key.ID != created.Id {
		t.Fatalf("cross-provisioner request removed EAB key: %v", err)
	}
	status, _, _ = callEABAdmin(t, responder.CreateExternalAccountKey,
		super, http.MethodPost, "/admin/acme/eab/acme",
		`{"reference":"shared"}`, nil)
	if status != http.StatusConflict {
		t.Fatalf("duplicate EAB reference was accepted: %d", status)
	}
}
