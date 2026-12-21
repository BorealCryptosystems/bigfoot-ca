// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

type replacementHandlerDB struct {
	*acme.MockDB
	create func(*acme.Order, []*acme.Authorization, string) error
}

func (db *replacementHandlerDB) CreateOrderReplacing(_ context.Context,
	order *acme.Order, authorizations []*acme.Authorization, replacesID string,
) error {
	return db.create(order, authorizations, replacesID)
}

func (*replacementHandlerDB) CreatePoPOrderReplacing(context.Context,
	*acme.Order, []*acme.Authorization, [sha256.Size]byte, string,
) error {
	return acme.NewErrorISE("unexpected PoP replacement")
}

func (*replacementHandlerDB) ReleaseOrderReplacement(context.Context, string) error {
	return nil
}

func TestNewOrderUsesAtomicReplacementStore(t *testing.T) {
	prov := newACMEProv(t)
	account := &acme.Account{ID: "account"}
	leaf := &x509.Certificate{
		AuthorityKeyId: []byte{1, 2, 3}, SerialNumber: big.NewInt(128),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"example.test"},
	}
	identifier, err := acme.ARIIdentifier(leaf)
	if err != nil {
		t.Fatal(err)
	}
	priorCert := &acme.Certificate{ID: "internal-cert-id", AccountID: account.ID,
		OrderID: "prior-order", Leaf: leaf}
	priorOrder := &acme.Order{ID: "prior-order", AccountID: account.ID,
		ProvisionerID: prov.GetID(), CertificateID: priorCert.ID,
		Status:      acme.StatusValid,
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}}
	payload, err := json.Marshal(NewOrderRequest{
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
		Replaces:    &identifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		result error
		status int
	}{
		{name: "created", status: http.StatusCreated},
		{name: "already replaced", result: acme.NewError(acme.ErrorAlreadyReplacedType,
			"certificate already replaced"), status: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockMustAuthority(t, &mockCA{})
			store := &replacementHandlerDB{MockDB: &acme.MockDB{
				MockGetCertificateBySerial: func(_ context.Context, serial string) (*acme.Certificate, error) {
					if serial != "128" {
						t.Fatalf("unexpected serial %q", serial)
					}
					return priorCert, nil
				},
				MockGetOrder: func(_ context.Context, id string) (*acme.Order, error) {
					if id != priorOrder.ID {
						t.Fatalf("unexpected prior order %q", id)
					}
					return priorOrder, nil
				},
				MockCreateChallenge: func(context.Context, *acme.Challenge) error {
					t.Fatal("challenge persisted outside replacement transaction")
					return nil
				},
				MockCreateAuthorization: func(context.Context, *acme.Authorization) error {
					t.Fatal("authorization persisted outside replacement transaction")
					return nil
				},
				MockCreateOrder: func(context.Context, *acme.Order) error {
					t.Fatal("order persisted outside replacement transaction")
					return nil
				},
			}}
			store.create = func(order *acme.Order,
				authorizations []*acme.Authorization, replacesID string) error {
				if replacesID != identifier || order.Replaces != identifier ||
					len(authorizations) != 1 || len(authorizations[0].Challenges) == 0 ||
					authorizations[0].ID != "" {
					t.Fatalf("invalid atomic order input: %+v, %q", order, replacesID)
				}
				if tc.result != nil {
					return tc.result
				}
				order.ID = "new-order"
				authorizations[0].ID = "new-authz"
				order.AuthorizationIDs = []string{"new-authz"}
				return nil
			}
			ctx := acme.NewProvisionerContext(context.Background(), prov)
			ctx = context.WithValue(ctx, accContextKey, account)
			ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: payload})
			ctx = newBaseContext(ctx, store, acme.NewLinker("example.test", "acme"))
			request := httptest.NewRequest(http.MethodPost, "/acme/prov/new-order", nil).WithContext(ctx)
			response := httptest.NewRecorder()
			NewOrder(response, request)
			if response.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, tc.status, response.Body.String())
			}
			if tc.status == http.StatusCreated {
				var got acme.Order
				if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Replaces != identifier {
					t.Fatalf("replaces = %q, want %q", got.Replaces, identifier)
				}
			}
		})
	}
}
