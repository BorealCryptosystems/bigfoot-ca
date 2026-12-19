// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func orderPageTestKey(accountID, orderID string) []byte {
	key := append([]byte{byte(len(accountID))}, accountID...)
	key = append(key, make([]byte, 8)...)
	return append(key, orderID...)
}

func TestAccountOrderCursorValidation(t *testing.T) {
	const accountID = "account-id"
	key := orderPageTestKey(accountID, "order-1")
	token, err := encodeAccountOrderCursor(accountID, key)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		query string
		want  []byte
	}{
		{"first-page", "", nil},
		{"next-page", "cursor=" + token, key},
		{"empty", "cursor=", nil},
		{"duplicate", "cursor=" + token + "&cursor=" + token, nil},
		{"unknown-parameter", "foo=" + token, nil},
		{"percent-encoded", "cursor=%41", nil},
		{"overlong", "cursor=" + strings.Repeat("A", maxAccountOrderCursorQueryBytes), nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost,
				"https://ca.example.test/acme/prov/account/account-id/orders", http.NoBody)
			req.URL.RawQuery = test.query
			got, err := accountOrderCursor(req, accountID)
			if test.name == "first-page" || test.name == "next-page" {
				if err != nil || !bytes.Equal(got, test.want) {
					t.Fatalf("cursor = %x, %v; want %x", got, err, test.want)
				}
			} else if err == nil {
				t.Fatal("invalid cursor was accepted")
			}
		})
	}
	foreign := httptest.NewRequest(http.MethodPost,
		"https://ca.example.test/acme/prov/account/other/orders?cursor="+token, http.NoBody)
	if _, err := accountOrderCursor(foreign, "other"); err == nil {
		t.Fatal("cursor from another account was accepted")
	}
}

func TestAccountOrdersPageLinkAndRefusals(t *testing.T) {
	const accountID = "account-id"
	key := orderPageTestKey(accountID, "order-1")
	route := chi.NewRouteContext()
	route.URLParams.Add("accID", accountID)
	ctx := context.WithValue(context.Background(), chi.RouteCtxKey, route)
	ctx = context.WithValue(ctx, accContextKey, &acme.Account{ID: accountID})
	provisioner := newProv()
	ctx = acme.NewProvisionerContext(ctx, provisioner)
	base := "https://ca.example.test/acme/" + url.PathEscape(provisioner.GetName()) +
		"/account/account-id/orders"
	t.Run("empty-page-with-next", func(t *testing.T) {
		store := &accountOrdersPageDB{
			MockDB: &acme.MockDB{},
			page: func(_ context.Context, id string, after []byte, limit int) ([]string, []byte, error) {
				if id != accountID || len(after) != 0 || limit != accountOrderPageSize {
					t.Fatal("unexpected pager arguments")
				}
				return nil, key, nil
			},
		}
		request := httptest.NewRequest(http.MethodPost, base, http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			store, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusOK ||
			strings.TrimSpace(response.Body.String()) != `{"orders":[]}` {
			t.Fatalf("page response: %d %s", response.Code, response.Body.String())
		}
		token, err := encodeAccountOrderCursor(accountID, key)
		if err != nil {
			t.Fatal(err)
		}
		want := "<" + base + "?cursor=" + token + ">; rel=\"next\""
		if response.Header().Get("Link") != want {
			t.Fatalf("Link = %q; want %q", response.Header().Get("Link"), want)
		}
	})
	t.Run("next-page-ends-list", func(t *testing.T) {
		token, err := encodeAccountOrderCursor(accountID, key)
		if err != nil {
			t.Fatal(err)
		}
		store := &accountOrdersPageDB{
			MockDB: &acme.MockDB{},
			page: func(_ context.Context, id string, after []byte, limit int) ([]string, []byte, error) {
				if id != accountID || !bytes.Equal(after, key) || limit != accountOrderPageSize {
					t.Fatal("unexpected next-page arguments")
				}
				return []string{"order-2"}, nil, nil
			},
		}
		request := httptest.NewRequest(http.MethodPost, base+"?cursor="+token, http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			store, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusOK || response.Header().Get("Link") != "" ||
			!strings.Contains(response.Body.String(), "/order/order-2") {
			t.Fatalf("last page response: %d %s", response.Code, response.Body.String())
		}
	})
	t.Run("non-advancing-cursor", func(t *testing.T) {
		token, err := encodeAccountOrderCursor(accountID, key)
		if err != nil {
			t.Fatal(err)
		}
		store := &accountOrdersPageDB{
			MockDB: &acme.MockDB{},
			page: func(context.Context, string, []byte, int) ([]string, []byte, error) {
				return nil, key, nil
			},
		}
		request := httptest.NewRequest(http.MethodPost, base+"?cursor="+token, http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			store, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusInternalServerError || response.Header().Get("Link") != "" {
			t.Fatalf("non-advancing page response: %d", response.Code)
		}
	})
	t.Run("oversized-page", func(t *testing.T) {
		store := &accountOrdersPageDB{
			MockDB: &acme.MockDB{},
			page: func(context.Context, string, []byte, int) ([]string, []byte, error) {
				return make([]string, accountOrderPageSize+1), nil, nil
			},
		}
		request := httptest.NewRequest(http.MethodPost, base, http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			store, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusInternalServerError || response.Header().Get("Link") != "" {
			t.Fatalf("oversized page response: %d", response.Code)
		}
	})
	t.Run("backend-without-pagination", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, base, http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			&acme.MockDB{}, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusInternalServerError || response.Header().Get("Link") != "" {
			t.Fatalf("unpaged backend response: %d", response.Code)
		}
	})
	t.Run("malformed-query-precedes-pager", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, base+"?cursor=&cursor=x", http.NoBody)
		response := httptest.NewRecorder()
		GetOrdersByAccountID(response, request.WithContext(acme.NewContext(ctx,
			&acme.MockDB{}, nil, acme.NewLinker("ca.example.test", "acme"), nil)))
		if response.Code != http.StatusBadRequest || response.Header().Get("Link") != "" {
			t.Fatalf("malformed query response: %d", response.Code)
		}
	})
}
