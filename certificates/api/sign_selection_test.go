// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSignRequestPreservesIssuerSelection(t *testing.T) {
	for _, selected := range []string{"d7a6fa32-b2f4-4408-923c-e901d8123a94", ""} {
		t.Run(selected, func(t *testing.T) {
			var request SignRequest
			require.NoError(t, json.Unmarshal([]byte(`{"issuerGeneration":"`+selected+`"}`), &request))
			encoded, err := json.Marshal(request)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(encoded, &fields))
			require.Contains(t, fields, "issuerGeneration")
			var value string
			require.NoError(t, json.Unmarshal(fields["issuerGeneration"], &value))
			require.Equal(t, selected, value)
		})
	}
}

func TestSignRequestOmitsUnselectedIssuer(t *testing.T) {
	encoded, err := json.Marshal(SignRequest{})
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "issuerGeneration")
}
