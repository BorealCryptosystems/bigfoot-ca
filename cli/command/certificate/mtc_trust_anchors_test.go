// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenerationCLITrustAnchors(t *testing.T) {
	f := newGenerationCLIFixture(t)
	flags := f.writePolicy(t)
	_, err := runGenerationCLI(t, bootstrapMTCTrustCommand(), append(flags, f.policy, f.configuration, f.anchor)...)
	require.NoError(t, err)
	hashes := func() [2][32]byte {
		a, err := os.ReadFile(f.configuration)
		require.NoError(t, err)
		b, err := os.ReadFile(f.anchor)
		require.NoError(t, err)
		return [2][32]byte{sha256.Sum256(a), sha256.Sum256(b)}
	}
	before := hashes()
	args := append(f.identityFlags(), "--log-number=1", f.configuration, f.anchor)
	output, err := runGenerationCLI(t, mtcTrustAnchorsCommand(), args...)
	require.NoError(t, err)
	var record struct {
		Version uint64   `json:"version"`
		IDs     []string `json:"trustAnchorIds"`
	}
	require.NoError(t, json.Unmarshal(output, &record))
	require.Equal(t, f.document.PolicyVersion, record.Version)
	require.Len(t, record.IDs, 1)
	for _, number := range []string{"0", "2", "65536"} {
		_, err = runGenerationCLI(t, mtcTrustAnchorsCommand(), append(f.identityFlags(), "--log-number="+number, f.configuration, f.anchor)...)
		require.Error(t, err)
	}
	require.Equal(t, before, hashes(), "inspection must not write either domain")
}
