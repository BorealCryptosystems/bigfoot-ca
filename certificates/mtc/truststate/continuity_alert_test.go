// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestContinuityAlertEncodingV2(t *testing.T) {
	// Independent bytes, including the last serial interval, a uint16
	// count of one and the single alarm on log seven at size three.
	const wire = "02" +
		"1111111111111111111111111111111111111111111111111111111111111111" +
		"0000000000000001" +
		"2222222222222222222222222222222222222222222222222222222222222222" +
		"02010000000000000009" +
		"3333333333333333333333333333333333333333333333333333333333333333" +
		"01" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"000100070000000000000001" +
		"4444444444444444444444444444444444444444444444444444444444444444" +
		"00000001ffffffffffffffff010000000000000000" +
		"000100070000000000000003" +
		"5555555555555555555555555555555555555555555555555555555555555555" +
		"6666666666666666666666666666666666666666666666666666666666666666"
	data, err := hex.DecodeString(wire)
	require.NoError(t, err)
	const count = 213
	const alert = count + 2
	require.Len(t, data, 289)
	record := generationRecordFixture()
	c := HeadConflict{Size: 3}
	for i := range c.First {
		c.First[i] = 0x55
		c.Second[i] = 0x66
	}
	record.Heads[0].Conflict = c
	limits := generationRecordLimits{MaxHeads: 1, MaxRanges: 1}
	maximum, err := limits.maxBytes()
	require.NoError(t, err)
	require.Equal(t, 289, maximum)
	encoded, err := encodeGenerationSecurity(record, limits)
	require.NoError(t, err)
	require.Equal(t, data, encoded)
	decoded, err := decodeGenerationSecurity(data, limits)
	require.NoError(t, err)
	require.Equal(t, record, decoded)

	// An extra byte is within the configured budget here. It must be
	// rejected by the tail grammar rather than the outer size limit.
	roomy := generationRecordLimits{MaxHeads: 3, MaxRanges: 1}
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"count-zero", func(b []byte) []byte { b[count+1] = 0; return b[:alert] }},
		{"count-above-heads", func(b []byte) []byte { b[count+1] = 2; return append(b, b[alert:]...) }},
		{"count-mismatch", func(b []byte) []byte { return append(b, b[alert:]...) }},
		{"extra-byte", func(b []byte) []byte { return append(b, 0) }},
		{"version-three", func(b []byte) []byte { b[0] = 3; return b }},
		{"same-roots", func(b []byte) []byte { copy(b[alert+42:], b[alert+10:alert+42]); return b }},
		{"size-zero", func(b []byte) []byte { clear(b[alert+2 : alert+10]); return b }},
		{"size-overflow", func(b []byte) []byte { b[alert+2] = 1; return b }},
		{"unknown-log", func(b []byte) []byte { b[alert+1] = 8; return b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.change(bytes.Clone(data))
			if tc.name == "count-zero" || tc.name == "count-above-heads" || tc.name == "count-mismatch" || tc.name == "extra-byte" {
				// Check the pre-allocation guard independently of subsequent
				// duplicate or foreign log checks in the full decoder.
				require.False(t, validSecurityTail(bad, 1, 196, 1))
			}
			_, err := decodeGenerationSecurity(bad, roomy)
			require.ErrorIs(t, err, ErrState)
		})
	}
	capped := generationRecordLimits{MaxHeads: 1, MaxRanges: (database.MaxBoundedGetValueBytes - 196) / 17}
	maximum, err = capped.maxBytes()
	require.NoError(t, err)
	require.Equal(t, database.MaxBoundedGetValueBytes, maximum)
	capped.MaxRanges++
	_, err = capped.maxBytes()
	require.ErrorIs(t, err, ErrLimit)
}
