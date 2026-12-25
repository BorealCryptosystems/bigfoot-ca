// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRoutedRARecord(t *testing.T) {
	// Exercise the journal codec independently of HTTP decoding.
	original := record{Receipt: Receipt{ID: "local"}, Routed: &routeEvidence{}, Phase: engaged}
	original.Routed.Binding.CSR[0] = 21
	data, err := encode(original)
	require.NoError(t, err)
	var out record
	require.NoError(t, decodeRecord(data, &out))
	require.Equal(t, original, out)
	for _, bad := range [][]byte{
		append([]byte(`{"phase":"engaged",`), data[1:]...),
		append([]byte(`{"unexpected":null,`), data[1:]...),
		bytes.Replace(data, []byte(`"phase"`), []byte(`"Phase"`), 1),
		bytes.Replace(data, []byte(`"CSR":[21,`), []byte(`"CSR":[`), 1),
		append(bytes.Clone(data), '0'),
		bytes.Repeat([]byte{' '}, MaxReceipt+1),
	} {
		require.NotEqual(t, data, bad)
		require.Error(t, decodeRecord(bad, &out))
		require.Equal(t, original, out)
	}
}
