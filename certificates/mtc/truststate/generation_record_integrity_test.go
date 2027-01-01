// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestGenerationSecurityWitness(t *testing.T) {
	record := generationRecordFixture()
	h := &record.Heads[0]
	h.Size = 5
	h.Attestation = [32]byte{9}
	h.Conflict = HeadConflict{Size: 5, First: h.Root, Second: merkle.LeafHash([]byte("other")), FirstID: h.Attestation, SecondID: [32]byte{10}}
	resolution := resolvedConflict{
		Resume:   GenerationHead{Log: 7, Size: 5, Root: h.Root},
		Decision: [32]byte{1},
		Pairs:    []HeadConflict{h.Conflict},
		Scope: HistoricalScope{
			Rejected:  GenerationHead{Log: 7, Size: 5, Root: h.Conflict.Second},
			Relations: CoverExtensions,
			Cutoff:    1790000000,
			Key:       [32]byte{2},
		},
	}
	h.Resolved = []resolvedConflict{resolution}
	derived := merkle.LeafHash([]byte("derived"))
	last := merkle.LeafHash([]byte("last"))
	h.Conflict = HeadConflict{Size: 4, First: merkle.LeafHash([]byte("claimed")), SecondSize: 5,
		Second: merkle.NodeHash(derived, last), Derived: derived, Witness: encodeWitness([]merkle.Hash{last}),
		FirstID: [32]byte{3}, SecondID: [32]byte{4}}
	limits := generationRecordLimits{MaxHeads: 1, MaxRanges: 1}
	data, err := encodeGenerationSecurity(record, limits)
	require.NoError(t, err)
	require.Len(t, data, 429+32+75+81+177)
	copyState, err := decodeGenerationSecurityShape(data)
	require.NoError(t, err)
	require.Equal(t, record, copyState)
	copyState.Heads[0].Resolved[0].Pairs[0].FirstID[0] ^= 1
	require.NotEqual(t, h.Resolved[0].Pairs[0], copyState.Heads[0].Resolved[0].Pairs[0])
	for end := range data {
		_, err = decodeGenerationSecurityShape(data[:end])
		require.Error(t, err)
	}
	const pair = 197 + 32
	const resolutionStart = pair + 177 + 32 + 2
	for _, i := range []int{pair + 48, pair + 144, pair + 176, pair + 177, resolutionStart + 8, resolutionStart + 72, resolutionStart + 73 + 8, resolutionStart + 73 + 40, resolutionStart + 73 + 81} {
		b := bytes.Clone(data)
		b[i] ^= 0x80
		_, err = decodeGenerationSecurityShape(b)
		require.Error(t, err, "mutation at %d", i)
	}
	// Reencoding is an invariant even for valid mutations of a variable
	// length record with pending and resolved incidents.
	for i := range data {
		data[i] ^= 1
		if got, err := decodeGenerationSecurityShape(data); err == nil {
			reencoded, err := encodeGenerationSecurity(got, limits)
			require.NoError(t, err)
			require.Equal(t, data, reencoded)
		}
		data[i] ^= 1
	}
}

func TestGenerationSecurityCapacity(t *testing.T) {
	// 154 + 11*49 + 246683*17 is exactly 4 MiB.
	limits := generationRecordLimits{MaxHeads: 11, MaxRanges: 246683}
	record := generationRecordFixture()
	record.Heads = make([]generationHead, limits.MaxHeads)
	for i := range record.Heads {
		record.Heads[i] = generationHead{Log: uint16(i + 1), Size: 1, Root: merkle.Hash{1}}
	}
	record.Ranges = make([]generationRange, limits.MaxRanges)
	for i := range record.Ranges {
		record.Ranges[i].Start = 2 * uint64(i)
		binary.BigEndian.PutUint64(record.Ranges[i].End[1:], uint64(2*i+1))
	}
	data, err := encodeGenerationSecurity(record, limits)
	require.NoError(t, err)
	require.Len(t, data, database.MaxBoundedGetValueBytes)
	decoded, err := decodeGenerationSecurityShape(data)
	require.NoError(t, err)
	require.True(t, equalGenerationHeads(record.Heads, decoded.Heads))
	require.True(t, equalGenerationRanges(record.Ranges, decoded.Ranges))
	_, err = decodeGenerationSecurityShape(data[:len(data)-1])
	require.Error(t, err)
	_, err = decodeGenerationSecurityShape(append(data, 0))
	require.Error(t, err)
	record.Heads[0].Attestation = [32]byte{3}
	_, err = encodeGenerationSecurity(record, limits)
	require.ErrorIs(t, err, ErrLimit)
	bytes, err := securityBytes(database.MaxBoundedGetValueBytes-32, record.Heads, true)
	require.NoError(t, err)
	require.Equal(t, database.MaxBoundedGetValueBytes-32, bytes)
	_, err = securityBytes(database.MaxBoundedGetValueBytes-31, record.Heads, false)
	require.ErrorIs(t, err, ErrLimit)
}
