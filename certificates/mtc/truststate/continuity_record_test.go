// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConflictRecordPreservesFloor(t *testing.T) {
	r := generationRecordFixture()
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 1}
	r.Heads[0].Conflict = HeadConflict{Size: 1, First: r.Heads[0].Root}
	second := r.Heads[0]
	second.Log++
	r.Heads = append(r.Heads, second)
	data, err := encodeGenerationSecurity(r, limits)
	require.NoError(t, err)
	require.Equal(t, generationSecurityFormat, data[0])
	for i := range data {
		_, err = decodeGenerationSecurity(data[:i], limits)
		require.Error(t, err)
	}
	decoded, err := decodeGenerationSecurity(data, limits)
	require.NoError(t, err)
	require.Equal(t, r, decoded)
	decoded.Heads[0].Conflict = HeadConflict{}
	require.ErrorIs(t, generationPreservesFloor(r, decoded, limits), ErrRollback)
	decoded.Version++
	// A newer policy alone cannot clear an unresolved incident.
	require.ErrorIs(t, generationPreservesFloor(r, decoded, limits), ErrRollback)
	decoded.Heads[0].Size++
	require.ErrorIs(t, generationPreservesFloor(r, decoded, limits), ErrRollback)
	// Repeating a journal in place is never canonical.
	start := 150 + journalBytes + conflictBytes
	copy(data[start:start+2], data[150:152])
	_, err = decodeGenerationSecurity(data, limits)
	require.Error(t, err)
}

func TestGenerationCaptureRejectsForeignKey(t *testing.T) {
	pair := openGenerationTestPair(t, "bbolt")
	initialGenerationPair(t, pair)
	d := pair.configuration
	require.NoError(t, d.db.Set(generationTable, []byte("alien"), []byte("unexpected")))
	_, _, err := d.capture(t.Context())
	require.ErrorIs(t, err, ErrState)
}
