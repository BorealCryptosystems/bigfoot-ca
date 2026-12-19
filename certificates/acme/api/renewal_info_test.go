// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestGetRenewalInfo(t *testing.T) {
	prov := newACMEProv(t)
	leaf := &x509.Certificate{
		AuthorityKeyId: []byte{1, 2, 3},
		SerialNumber:   big.NewInt(128),
		NotBefore:      time.Now().Add(-24 * time.Hour).UTC(),
		NotAfter:       time.Now().Add(48 * time.Hour).UTC(),
	}
	identifier, err := acme.ARIIdentifier(leaf)
	if err != nil {
		t.Fatal(err)
	}
	cert := &acme.Certificate{ID: "cert", AccountID: "account", OrderID: "order", Leaf: leaf}
	order := &acme.Order{ID: "order", AccountID: "account", ProvisionerID: prov.GetID(), CertificateID: "cert"}
	expiredLeaf := *leaf
	expiredLeaf.NotAfter = time.Now().Add(-time.Hour)
	expiredCert := *cert
	expiredCert.Leaf = &expiredLeaf

	for _, tc := range []struct {
		name       string
		identifier string
		cert       *acme.Certificate
		order      *acme.Order
		storageErr error
		wantStatus int
	}{
		{name: "valid", identifier: identifier, cert: cert, order: order, wantStatus: http.StatusOK},
		{name: "malformed", identifier: "not-an-identifier", cert: cert, order: order, wantStatus: http.StatusBadRequest},
		{name: "wrong AKI", identifier: "AQ.AIA", cert: cert, order: order, wantStatus: http.StatusNotFound},
		{name: "wrong provisioner", identifier: identifier, cert: cert,
			order: &acme.Order{ID: "order", AccountID: "account", ProvisionerID: "other", CertificateID: "cert"}, wantStatus: http.StatusNotFound},
		{name: "expired", identifier: identifier, cert: &expiredCert, order: order, wantStatus: http.StatusNotFound},
		{name: "unknown", identifier: identifier, wantStatus: http.StatusNotFound},
		{name: "unknown in storage", identifier: identifier, storageErr: acme.NewError(acme.ErrorMalformedType, "certificate not found"), wantStatus: http.StatusNotFound},
		{name: "storage unavailable", identifier: identifier, storageErr: errors.New("storage unavailable"), wantStatus: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			db := &acme.MockDB{
				MockGetCertificateBySerial: func(_ context.Context, serial string) (*acme.Certificate, error) {
					calls++
					if serial != "128" {
						t.Fatalf("unexpected serial %s", serial)
					}
					return tc.cert, tc.storageErr
				},
				MockGetOrder: func(_ context.Context, id string) (*acme.Order, error) {
					if id != "order" {
						t.Fatalf("unexpected order %s", id)
					}
					return tc.order, nil
				},
			}
			ctx := acme.NewProvisionerContext(context.Background(), prov)
			ctx = acme.NewDatabaseContext(ctx, db)
			route := chi.NewRouteContext()
			route.URLParams.Add("certID", tc.identifier)
			ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
			request := httptest.NewRequest(http.MethodGet, "/renewal-info/"+tc.identifier, nil).WithContext(ctx)
			response := httptest.NewRecorder()
			GetRenewalInfo(response, request)
			if response.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", response.Code, tc.wantStatus, response.Body.String())
			}
			if tc.name == "malformed" && calls != 0 {
				t.Fatal("malformed identifier reached storage")
			}
			if tc.wantStatus == http.StatusOK {
				if response.Header().Get("Retry-After") == "" {
					t.Fatal("Retry-After is missing")
				}
				var body RenewalInfoResponse
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if !body.SuggestedWindow.Start.Before(body.SuggestedWindow.End) {
					t.Fatal("invalid suggested window")
				}
			}
		})
	}
}

func TestDirectoryAdvertisesRenewalInfoOnlyWithStore(t *testing.T) {
	prov := newACMEProv(t)
	for _, tc := range []struct {
		name string
		db   acme.DB
		want bool
	}{
		{name: "replacement store", db: &replacementHandlerDB{MockDB: &acme.MockDB{}}, want: true},
		{name: "legacy store", db: &acme.MockDB{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := acme.NewProvisionerContext(context.Background(), prov)
			ctx = newBaseContext(ctx, tc.db, acme.NewLinker("example.test", "acme"))
			request := httptest.NewRequest(http.MethodGet, "/acme/prov/directory", nil).WithContext(ctx)
			response := httptest.NewRecorder()
			GetDirectory(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("directory status = %d: %s", response.Code, response.Body.String())
			}
			var directory Directory
			if err := json.Unmarshal(response.Body.Bytes(), &directory); err != nil {
				t.Fatal(err)
			}
			if (directory.RenewalInfo != "") != tc.want {
				t.Fatalf("renewalInfo = %q, want advertised %t", directory.RenewalInfo, tc.want)
			}
		})
	}
}
