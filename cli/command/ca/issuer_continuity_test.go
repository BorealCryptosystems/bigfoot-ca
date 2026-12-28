// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIssuerContinuityArguments(t *testing.T) {
	for _, args := range [][]string{
		{"inspect"}, {"prepare"}, {"check"},
		{"inspect", "dossier", "--max-input-bytes", "100"},
		{"inspect", "dossier", "--offline", "--max-input-bytes", "0"},
		{"check", "dossier", "--offline", "--max-input-bytes", "100", "--timeout", "0s"},
		{"check", "dossier", "extra", "--offline", "--max-input-bytes", "100"},
		{"prepare", "dossier", "--offline", "--max-input-bytes", "100", "--fingerprint", "bad"},
		{"prepare", "dossier", "--offline", "--max-input-bytes", "100"},
	} {
		_, err := runIssuerLocal(t, nil, append([]string{"continuity"}, args...)...)
		require.Error(t, err)
	}
}
