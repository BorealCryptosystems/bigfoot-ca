// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestBoundOrderNoClientSelection(t *testing.T) {
	for _, member := range []string{
		`"issuerGeneration":null`, `"issuerGeneration":""`, `"issuerGeneration":"target"`,
		`"IssuerGeneration":"target"`, `"issuerGeneration":"target","issuerGeneration":"target"`,
		`"issuer\u0047eneration":"target"`, `"assignment":{}`,
		`"population":"a"`, `"Population":null`, `"popul\u0061tion":""`, `"population":"a","population":"a"`,
	} {
		_, err := DecodeNewOrderRequest([]byte(`{"identifiers":[{"type":"dns","value":"example.test"}],` + member + `}`))
		require.Error(t, err)
		var request FinalizeRequest
		require.Error(t, parseCSRFinalizePayload([]byte(`{"csr":"AA",`+member+`}`), &request))
	}
}

func TestBoundOrderSelectionErrors(t *testing.T) {
	r := httptest.NewRequest("POST", "/acme/test/new-order", nil)
	stale := httptest.NewRecorder()
	require.True(t, renderOrderSelectionError(stale, r, registry.ErrStaleOrderRevision))
	require.Equal(t, 503, stale.Code)
	require.Equal(t, "1", stale.Header().Get("Retry-After"))
	require.Contains(t, stale.Body.String(), "serverInternal")
	denied := httptest.NewRecorder()
	require.True(t, renderOrderSelectionError(denied, r, registry.ErrNoOrderBinding))
	require.Equal(t, 401, denied.Code)
	require.Empty(t, denied.Header().Get("Retry-After"))
	require.Contains(t, denied.Body.String(), "unauthorized")
	for _, err := range []error{registry.ErrConflict, registry.ErrStore, registry.ErrUncertain, nil} {
		other := httptest.NewRecorder()
		require.False(t, renderOrderSelectionError(other, r, err))
		require.Empty(t, other.Header().Get("Retry-After"))
		require.Empty(t, other.Body.String())
	}
}
