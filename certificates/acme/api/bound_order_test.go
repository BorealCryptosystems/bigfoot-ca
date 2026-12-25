// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestBoundOrderNoClientSelection(t *testing.T) {
	for _, member := range []string{
		`"issuerGeneration":null`, `"issuerGeneration":""`, `"issuerGeneration":"target"`,
		`"IssuerGeneration":"target"`, `"issuerGeneration":"target","issuerGeneration":"target"`,
		`"issuer\u0047eneration":"target"`, `"assignment":{}`,
	} {
		_, err := DecodeNewOrderRequest([]byte(`{"identifiers":[{"type":"dns","value":"example.test"}],` + member + `}`))
		require.Error(t, err)
		var request FinalizeRequest
		require.Error(t, parseCSRFinalizePayload([]byte(`{"csr":"AA",`+member+`}`), &request))
	}
}
