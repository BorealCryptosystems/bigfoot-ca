package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestGetCertificateKeepsVariableLengthChain(t *testing.T) {
	certificates := make([]*x509.Certificate, 5)
	for i := range certificates {
		certificates[i] = &x509.Certificate{Raw: []byte{0x30, byte(i + 1)}}
	}
	db := &acme.MockDB{
		MockGetCertificate: func(_ context.Context, id string) (*acme.Certificate, error) {
			if id != "chain" {
				t.Fatalf("certificate id = %q", id)
			}
			return &acme.Certificate{
				ID: "chain", AccountID: "owner", Leaf: certificates[0],
				Intermediates: certificates[1:],
			}, nil
		},
	}
	route := chi.NewRouteContext()
	route.URLParams.Add("certID", "chain")
	ctx := context.WithValue(context.Background(), accContextKey, &acme.Account{ID: "owner"})
	ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
	ctx = acme.NewDatabaseContext(ctx, db)
	request := httptest.NewRequest(http.MethodPost, "/acme/acme/certificate/chain", http.NoBody)
	response := httptest.NewRecorder()
	GetCertificate(response, request.WithContext(ctx))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	for i, expected := range certificates {
		block, rest := pem.Decode(body)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, expected.Raw) {
			t.Fatalf("chain element %d was changed or omitted", i)
		}
		body = rest
	}
	if len(bytes.TrimSpace(body)) != 0 {
		t.Fatal("extra chain bytes")
	}
}
