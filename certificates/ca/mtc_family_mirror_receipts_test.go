// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/stretchr/testify/require"
)

func TestMTCHistoricalMirrorNameBoundary(t *testing.T) {
	for _, id := range [][]byte{{9}, {0x81, 0, 1}, {0x81, 0x80, 0, 0}} {
		name, err := certificate.Name(id)
		require.NoError(t, err)
		decoded, err := mtcMirrorIDFromName(name)
		require.NoError(t, err)
		require.Equal(t, id, decoded)
	}
	for _, name := range []string{"", "9", "oid/1.3.6.1.4.1.", "oid/1.3.6.1.4.1.0",
		"oid/1.3.6.1.4.1.09", "oid/1.3.6.1.4.1.+9", "oid/1.3.6.1.4.1.18446744073709551616",
		"oid/1.3.6.1.4.1." + strings.Repeat("1.", 33) + "1", strings.Repeat("1", 257)} {
		_, err := mtcMirrorIDFromName(name)
		require.Error(t, err, "%s", name)
	}
}
