// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMTCIdentityCommandArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"unopened.json"},
		{"unopened.json", "not-a-uuid"},
		{"unopened.json", "00000000-0000-0000-0000-000000000000"},
		{"unopened.json", "{c8ab0759-1aab-419b-b6a1-c790461a3b08}"},
	} {
		var output bytes.Buffer
		require.Error(t, bindMTCIdentity(t.Context(), args, &output))
		require.Empty(t, output.String())
	}
}
