// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/smallstep/nosql"
)

func TestAcceptsMTCProperties(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   bool
	}{
		{name: "absent"},
		{name: "classic only", values: []string{"application/pem-certificate-chain"}},
		{name: "exact", values: []string{"application/pem-certificate-chain-with-properties"}, want: true},
		{name: "weighted", values: []string{"application/pem-certificate-chain, application/pem-certificate-chain-with-properties; q=0.5"}, want: true},
		{name: "forbidden", values: []string{"application/pem-certificate-chain-with-properties; q=0"}},
		{name: "invalid weight", values: []string{"application/pem-certificate-chain-with-properties; q=NaN"}},
		{name: "lookalike", values: []string{"application/pem-certificate-chain-with-properties-extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := acceptsMTCProperties(tc.values); got != tc.want {
				t.Fatalf("accept result = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGetCertificateKeepsClassicResponseWithPropertiesAccept(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile("../../authority/testdata/certs/foo.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("missing test certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cert := &acme.Certificate{
		ID: "classic-cert", AccountID: "account", OrderID: "legacy-order", Leaf: leaf,
	}
	// The handler reads a previously published certificate. The v3 writer
	// requires a full finalization transaction, outside this read-only test.
	record := fmt.Sprintf(`{"id":"%s","createdAt":"2026-01-01T00:00:00Z","accountID":"%s","orderID":"%s","leaf":"%s","intermediates":null}`,
		cert.ID, cert.AccountID, cert.OrderID, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(block)))
	if err := store.Set([]byte("acme_certs"), []byte(cert.ID), []byte(record)); err != nil {
		t.Fatal(err)
	}
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("certID", cert.ID)
	ctx := context.WithValue(context.Background(), accContextKey,
		&acme.Account{ID: cert.AccountID})
	ctx = context.WithValue(ctx, chi.RouteCtxKey, chiContext)
	ctx = acme.NewDatabaseContext(ctx, db)
	request := httptest.NewRequest(http.MethodPost, "/certificate/"+cert.ID,
		http.NoBody).WithContext(ctx)
	request.Header.Set("Accept", "application/pem-certificate-chain-with-properties")
	response := httptest.NewRecorder()
	GetCertificate(response, request)
	if response.Code != http.StatusOK ||
		response.Header().Get("Content-Type") != "application/pem-certificate-chain" {
		t.Fatalf("classic response changed: %d, %q", response.Code,
			response.Header().Get("Content-Type"))
	}
	if links := response.Header().Values("Link"); len(links) != 0 {
		t.Fatalf("classic response advertises MTC alternatives: %q", links)
	}
	returned, trailing := pem.Decode(response.Body.Bytes())
	if returned == nil || returned.Type != "CERTIFICATE" ||
		!bytes.Equal(returned.Bytes, leaf.Raw) || len(trailing) != 0 {
		t.Fatal("classic response contains MTC properties or changed certificate bytes")
	}
}

func TestConfiguredMTCChain(t *testing.T) {
	encoded, err := os.ReadFile("../../authority/testdata/certs/intermediate_ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("issuer fixture missing")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cert := &acme.Certificate{Leaf: &x509.Certificate{RawIssuer: ca.RawSubject}}
	chain, err := configuredMTCChain(cert, ca.Raw)
	if err != nil || len(chain) != 1 || !bytes.Equal(chain[0].Raw, ca.Raw) || len(cert.Intermediates) != 0 {
		t.Fatal("configured issuer missing or stored record changed")
	}
	cert.Intermediates = chain
	if got, err := configuredMTCChain(cert, ca.Raw); err != nil || len(got) != 1 {
		t.Fatal("stored issuer duplicated or rejected")
	}
	cert.Intermediates = []*x509.Certificate{{Raw: []byte{1}}}
	if _, err := configuredMTCChain(cert, ca.Raw); err == nil {
		t.Fatal("accepted a different stored issuer")
	}
	cert.Intermediates = nil
	cert.Leaf.RawIssuer = nil
	if _, err := configuredMTCChain(cert, ca.Raw); err == nil {
		t.Fatal("accepted a different issuer name")
	}
	if got, err := configuredMTCChain(cert, nil); err != nil || len(got) != 0 {
		t.Fatal("direct-key deployment acquired an issuer")
	}
}
