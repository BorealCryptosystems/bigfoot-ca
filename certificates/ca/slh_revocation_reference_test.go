// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSLHRevocationReference(t *testing.T) {
	const id = "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	wrap := func(request string) []byte {
		return []byte(`{"version":1,"proof":"parser-only","intermediates":[],"request":` + request + `}`)
	}
	// Syntax-only tests; signature and authorization require the real CA cases.
	for _, request := range []string{`{"serial":"16","passive":true}`, `{"issuanceId":"` + id + `","passive":true}`} {
		_, err := slhRevocationReference(wrap(request), 1024)
		require.NoError(t, err)
	}
	for _, request := range []string{
		`null`, `{}`, `{"passive":true,"issuanceId":""}`,
		`{"passive":true,"issuanceId":"not-an-id"}`,
		`{"passive":true,"issuanceId":null}`,
		`{"passive":true,"issuanceId":"` + id + `","issuanceId":"` + id + `"}`,
		`{"passive":true,"IssuanceId":"` + id + `"}`,
	} {
		_, err := slhRevocationReference(wrap(request), 1024)
		require.Error(t, err)
	}
	_, err := slhRevocationReference(wrap(`{"serial":"16","passive":true}`), 1)
	require.Error(t, err)
}
