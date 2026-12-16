//go:build go1.27

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

type compositeFinalizeAuthority struct{ *mockCA }

func (*compositeFinalizeAuthority) CompositeX509Profile() (string, bool) {
	return "id-MLDSA44-Ed25519-SHA512", true
}

func (*compositeFinalizeAuthority) SignCompositeWithContext(
	context.Context, casapi.X509Request, provisioner.SignOptions, ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	panic("unauthorized or invalid CSR reached signing")
}

func TestCompositeFinalizeChecksOwnerBeforeCSR(t *testing.T) {
	mockMustAuthority(t, &compositeFinalizeAuthority{mockCA: &mockCA{}})
	prov := newProv()
	for _, scenario := range []struct {
		name          string
		accountID     string
		provisionerID string
		wantStatus    int
	}{
		{
			name:          "different account",
			accountID:     "other-account",
			provisionerID: prov.GetID(),
			wantStatus:    http.StatusUnauthorized,
		},
		{
			name:          "different provisioner",
			accountID:     "owner",
			provisionerID: "other-provisioner",
			wantStatus:    http.StatusUnauthorized,
		},
		{
			name:          "owner reaches CSR validation",
			accountID:     "owner",
			provisionerID: prov.GetID(),
			wantStatus:    http.StatusBadRequest,
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			store := &acme.MockDB{
				MockGetOrder: func(_ context.Context, id string) (*acme.Order, error) {
					if id != "order-id" {
						t.Fatalf("queried order %q", id)
					}
					return &acme.Order{
						ID:            id,
						AccountID:     scenario.accountID,
						ProvisionerID: scenario.provisionerID,
					}, nil
				},
			}
			ctx := acme.NewProvisionerContext(context.Background(), prov)
			ctx = context.WithValue(ctx, accContextKey, &acme.Account{ID: "owner"})
			ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: []byte(`{"csr":"!!!"}`)})
			ctx = newBaseContext(ctx, store, acme.NewLinker("ca.example.invalid", "acme"))
			route := chi.NewRouteContext()
			route.URLParams.Add("ordID", "order-id")
			ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
			request := httptest.NewRequest(http.MethodPost, "/acme/acme/order/order-id/finalize", nil)
			response := httptest.NewRecorder()
			FinalizeOrder(response, request.WithContext(ctx))
			if response.Code != scenario.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, scenario.wantStatus, response.Body.String())
			}
		})
	}
}
