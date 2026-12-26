// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// This recorder observes the real response renderer and logging adapter.
// It replaces no authority, store or other business component.
type orderLogRecorder struct {
	*httptest.ResponseRecorder
	fields map[string]any
}

func (w *orderLogRecorder) WithFields(fields map[string]any) {
	for k, v := range fields {
		w.fields[k] = v
	}
}

func (w *orderLogRecorder) Fields() map[string]any { return w.fields }

func TestOrderPendingOperatorLog(t *testing.T) {
	for _, bound := range []bool{false, true} {
		for _, status := range []acme.Status{acme.StatusProcessing, acme.StatusValid, acme.StatusInvalid} {
			t.Run(string(status)+map[bool]string{true: "-bound", false: "-unbound"}[bound], func(t *testing.T) {
				order := &acme.Order{ID: "public-order", Status: status,
					AccountID: "private-account", ProvisionerID: "private-provisioner"}
				if bound {
					order.Assignment = new(registry.Assignment)
				}
				recorder := &orderLogRecorder{
					ResponseRecorder: httptest.NewRecorder(),
					fields:           make(map[string]any),
				}
				render.JSON(recorder, httptest.NewRequest("GET", "/", nil), order)
				logged, ok := recorder.fields["response"].(string)
				require.True(t, ok)
				var view map[string]any
				require.NoError(t, json.Unmarshal([]byte(logged), &view))
				if bound && status == acme.StatusProcessing {
					require.Equal(t, "awaiting-verified-result", view["issuerFinalization"])
				} else if bound && status == acme.StatusInvalid {
					require.Equal(t, "publication-refused", view["issuerFinalization"])
				} else {
					require.NotContains(t, view, "issuerFinalization")
				}
				require.NotContains(t, recorder.Body.String(), "issuerFinalization")
				require.NotContains(t, logged, "private-account")
				require.NotContains(t, logged, "private-provisioner")
			})
		}
	}
}
