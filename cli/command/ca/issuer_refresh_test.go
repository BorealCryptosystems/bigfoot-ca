// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIssuerRefreshRefusals(t *testing.T) {
	for _, args := range [][]string{
		{"refresh-crls"},
		{"refresh-crls", "runtime.json", "--ca-config", "ca.json"},
		{"refresh-crls", "runtime.json", "--offline"},
		{"refresh-crls", "runtime.json", "extra", "--offline", "--ca-config", "ca.json"},
		{"refresh-crls", "runtime.json", "--offline", "--ca-config", "ca.json", "--timeout", "0s"},
		{"refresh-crls", "runtime.json", "--offline", "--ca-config", "ca.json", "--timeout", "-1s"},
	} {
		_, err := runIssuerLocal(t, nil, args...)
		require.ErrorContains(t, err, "supply one runtime manifest")
	}
}
