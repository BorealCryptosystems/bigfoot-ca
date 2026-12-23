// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

func TestACMEPoPContextBeforeDispatch(t *testing.T) {
	c := &ACMEClient{}
	calls := map[string]func(context.Context) error{
		"new": func(ctx context.Context) error {
			_, err := c.NewOrderContext(ctx, nil)
			return err
		},
		"tracked": func(ctx context.Context) error {
			_, err := c.NewTrackedOrderContext(ctx, nil)
			return err
		},
		"get": func(ctx context.Context) error {
			_, err := c.GetOrderContext(ctx, "")
			return err
		},
		"validate": func(ctx context.Context) error {
			return c.ValidateKEMChallengeContext(ctx, nil, nil, nil)
		},
		"finalize": func(ctx context.Context) error {
			return c.FinalizePoPOrderContext(ctx, "")
		},
		"certificate": func(ctx context.Context) error {
			_, _, err := c.GetCertificateContext(ctx, "")
			return err
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled call: %v", err)
			}
			if err := call(nil); err == nil {
				t.Fatal("nil context accepted")
			}
		})
	}
}

// A transport-only redirect probe never processes certificate requests.
func TestClientMutationRejectsRedirect(t *testing.T) {
	for _, status := range []int{307, 308} {
		for _, op := range []string{"sign", "renew", "renew-token", "rekey", "revoke", "revoke-mtls"} {
			t.Run(fmt.Sprintf("%d/%s", status, op), func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if hits.Add(1) != 1 || r.Method != http.MethodPost ||
						r.URL.Path != "/"+strings.Split(op, "-")[0] {
						t.Error("unexpected request or replay")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.Header().Set("Location", "/redirect-marker")
					w.WriteHeader(status)
					_, _ = w.Write([]byte("{}"))
				}))
				defer srv.Close()
				tr := srv.Client().Transport
				c, err := NewClient(srv.URL, WithTransport(tr))
				if err != nil {
					t.Fatal(err)
				}
				switch op {
				case "sign":
					_, err = c.Sign(&api.SignRequest{})
				case "renew":
					_, err = c.Renew(tr)
				case "renew-token":
					_, err = c.RenewWithToken(t.Name())
				case "rekey":
					_, err = c.Rekey(&api.RekeyRequest{}, tr)
				case "revoke":
					_, err = c.Revoke(&api.RevokeRequest{}, nil)
				case "revoke-mtls":
					_, err = c.Revoke(&api.RevokeRequest{}, tr)
				}
				if err == nil || hits.Load() != 1 || strings.Contains(err.Error(), "redirect-marker") {
					t.Fatalf("redirect not safely rejected, requests=%d", hits.Load())
				}
			})
		}
	}
}
