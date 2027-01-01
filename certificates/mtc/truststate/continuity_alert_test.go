// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestGenerationSecurityFormat(t *testing.T) {
	// Independent bytes with an unbound attestation, no prefix, one pair
	// on log seven and the last possible serial interval.
	wire := "4d" + strings.Repeat("11", 32) + "0000000000000001" +
		strings.Repeat("22", 32) + "02010000000000000009" +
		strings.Repeat("33", 32) + "01" + strings.Repeat("00", 32) +
		"000100070000000000000001" + strings.Repeat("44", 32) +
		"0000000001" + "0000000000000003" + strings.Repeat("55", 32) +
		"0000000000000000" + strings.Repeat("66", 32) +
		strings.Repeat("00", 97) + "0000" + "00000001ffffffffffffffff010000000000000000"
	data, err := hex.DecodeString(wire)
	require.NoError(t, err)
	require.Len(t, data, 397)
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
	require.Equal(t, 429, maximum)
	encoded, err := encodeGenerationSecurity(record, limits)
	require.NoError(t, err)
	require.Equal(t, data, encoded)
	decoded, err := decodeGenerationSecurity(data, limits)
	require.NoError(t, err)
	require.Equal(t, record, decoded)
	t.Run("all-foreign-markers", func(t *testing.T) {
		bad := bytes.Clone(data)
		for i := range 256 {
			if byte(i) == generationSecurityFormat {
				continue
			}
			bad[0] = byte(i)
			_, err := decodeGenerationSecurity(bad, limits)
			require.ErrorIs(t, err, ErrGenerationFormat)
			_, err = decodeGenerationSecurityShape(bad)
			require.ErrorIs(t, err, ErrGenerationFormat)
		}
	})
	const count = 195
	const alert = count + 2
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"count-zero", func(b []byte) []byte { b[count+1] = 0; return b }},
		{"count-overflow", func(b []byte) []byte { b[count] = 0xff; return b }},
		{"extra-byte", func(b []byte) []byte { return append(b, 0) }},
		{"same-roots", func(b []byte) []byte { copy(b[alert+48:], b[alert+8:alert+40]); return b }},
		{"size-zero", func(b []byte) []byte { clear(b[alert : alert+8]); return b }},
		{"size-overflow", func(b []byte) []byte { b[alert] = 1; return b }},
		{"second-size-equal", func(b []byte) []byte { b[alert+47] = 3; return b }},
		{"missing-witness", func(b []byte) []byte { b[alert+47] = 4; return b }},
		{"derived-without-witness", func(b []byte) []byte { b[alert+144] = 1; return b }},
		{"oversized-witness", func(b []byte) []byte { b[alert+176] = 97; return b }},
		{"zero-attestation", func(b []byte) []byte { b[192] = 1; return append(append(b[:193:193], make([]byte, 32)...), b[193:]...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.change(bytes.Clone(data))
			_, err := decodeGenerationSecurity(bad, limits)
			require.ErrorIs(t, err, ErrState)
		})
	}
	capped := generationRecordLimits{MaxHeads: 4, MaxRanges: 246654}
	maximum, err = capped.viewCapacity(nil)
	require.NoError(t, err)
	require.Equal(t, database.MaxBoundedGetValueBytes, maximum)
	capped.MaxRanges++
	_, err = capped.viewCapacity(nil)
	require.ErrorIs(t, err, ErrLimit)
}
