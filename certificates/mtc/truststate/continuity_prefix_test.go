// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/hex"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// The leaf data in Appendix A are not certificates. Keep the supplied
// endpoints independent of the proof implementation under test.
func TestContinuityConflictAppendix(t *testing.T) {
	hash := func(value string) (root merkle.Hash) {
		b, err := hex.DecodeString(value)
		require.NoError(t, err)
		require.Len(t, b, len(root))
		copy(root[:], b)
		return
	}
	leaf := func(s string) merkle.Hash { return merkle.LeafHash([]byte(s)) }
	ab := merkle.NodeHash(leaf("A"), leaf("B"))
	h := generationHead{Log: 7, Size: 3, Root: hash("961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5")}
	p := GenerationHead{Log: 7, Size: 4, Root: hash("5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca")}
	n := GenerationHead{Log: 7, Size: 5, Root: hash("2bdbcd79bf92b8dad52ba685f01bef520f0cda04468a13a6bd27bfbeebff64d7")}
	b := hash("2953a5deb841a5086bdedac85578d3c9ed2c0479ce9a8fbba7f3f9fa8a91c063")
	r := GenerationHead{Log: 7, Size: 5, Root: hash("03275bc4b9b83db83bf27b50800c7b09612eb5f3d92e71ad5bb1118490442618")}
	h.Conflict = HeadConflict{Size: 5, First: n.Root, Second: b}
	links := [][]merkle.Hash{{leaf("C"), leaf("D"), ab}, {leaf("E")}, {leaf("F")}}
	require.NoError(t, verifyCommonPrefix(h, n, p, 4, links))
	require.ErrorIs(t, verifyCommonPrefix(h, n, p, 5, links), ErrContinuityProof)
	require.Error(t, verifyCommonPrefix(h, n, p, 4, links[:2]))
	require.Error(t, verifyCommonPrefix(h, n, p, 4, append(links, nil)))
	for i := range links {
		links[i][0][0] ^= 1
		require.Error(t, verifyCommonPrefix(h, n, p, 4, links))
		links[i][0][0] ^= 1
	}
	wrong := n
	wrong.Log++
	require.Error(t, verifyCommonPrefix(h, wrong, p, 4, links))
	frozen := h
	frozen.Size = p.Size
	frozen.Root = p.Root
	require.NoError(t, verifyCommonPrefix(frozen, n, p, 4, links[1:]))
	frozen.Size = n.Size
	frozen.Root = n.Root
	require.NoError(t, verifyCommonPrefix(frozen, n, p, 4, links[1:]))
	frozen.Incomplete = true
	require.Error(t, verifyCommonPrefix(frozen, n, p, 4, links[1:]))
	frozen = h
	frozen.Size = 0
	frozen.Root = merkle.EmptyHash()
	require.Error(t, verifyCommonPrefix(frozen, n, p, 4, links))
	h.PMax = p
	require.True(t, preservesValidatedPrefixes(h, n, append(links[0], leaf("E")), links[1]))
	g := GenerationHead{Log: 7, Size: 5, Root: merkle.NodeHash(p.Root, leaf("G"))}
	require.True(t, preservesValidatedPrefixes(h, g, append(links[0], leaf("G")), []merkle.Hash{leaf("G")}))
	require.False(t, preservesValidatedPrefixes(h, g, append(links[0], leaf("G")), nil))
	changed := []merkle.Hash{leaf("C"), leaf("G"), ab, leaf("H")}
	require.True(t, prefixLink(GenerationHead{Log: 7, Size: 3, Root: h.Root}, r, changed))
	require.False(t, preservesValidatedPrefixes(h, r, changed, nil))
	require.True(t, h.observe(HeadConflict{Size: 5, First: b, Second: r.Root}))
	require.False(t, preservesValidatedPrefixes(h, r, changed, nil))
	require.Error(t, verifyCommonPrefix(h, n, p, 4, append(links, []merkle.Hash{leaf("H")})))
	shorter := GenerationHead{Log: 7, Size: 3, Root: h.Root}
	require.NoError(t, verifyCommonPrefix(h, n, shorter, 3, [][]merkle.Hash{append(links[0], leaf("E")), append(links[0], leaf("F")), changed}))
	require.False(t, preservesValidatedPrefixes(h, r, changed, nil))
}

func TestContinuityProtectedViews(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 1, MaxRanges: 1}
	base := generationRecordFixture()
	h := &base.Heads[0]
	root := func(s byte) merkle.Hash { return merkle.LeafHash([]byte{s}) }
	require.True(t, h.observe(HeadConflict{Size: 5, First: root(1), Second: root(2)}))
	require.False(t, h.observe(HeadConflict{Size: 5, First: root(2), Second: root(1)}))
	prev := *h
	require.True(t, h.observe(HeadConflict{Size: 5, First: root(2), Second: root(3)}))
	require.True(t, h.observe(HeadConflict{Size: 8, First: root(1), Second: root(2)}))
	h.PMax = GenerationHead{Log: 7, Size: 4, Root: root(4)}
	require.True(t, prev.preservedBy(*h, false))
	require.False(t, h.preservedBy(prev, true))
	encoded, err := encodeGenerationSecurity(base, limits)
	require.NoError(t, err)
	require.Equal(t, byte(generationPrefixVersion), encoded[0])
	record, err := decodeGenerationSecurityShape(encoded)
	require.NoError(t, err)
	require.Equal(t, base, record)
	// Neither a truncated prefix nor the obsolete rootless V3 marker can
	// drop an obligation. Disallow an equal-size replacement even on approval.
	old := append([]byte(nil), encoded[:len(encoded)-2*conflictBytes-prefixBytes]...)
	old = append(old, encoded[len(encoded)-2*conflictBytes:]...)
	old[0] = generationViewsVersion
	_, err = decodeGenerationSecurityShape(old)
	require.Error(t, err)
	swapped := *h
	swapped.PMax.Root[0] ^= 1
	require.False(t, h.preservedBy(swapped, true))
	swapped.PMax.Size = 3
	require.False(t, h.preservedBy(swapped, true))
	for _, v := range []GenerationHead{{Log: 8, Size: 4}, {Log: 7, Size: 1}, {Log: 7, Size: 5}, {Log: 7, Size: 0}} {
		swapped.PMax = v
		require.False(t, swapped.validConflict())
	}
	// Additional alerts without Pmax still have the V3 encoding.
	legacy := base
	legacy.Heads = []generationHead{*h}
	legacy.Heads[0].PMax = GenerationHead{}
	raw, err := encodeGenerationSecurity(legacy, limits)
	require.NoError(t, err)
	require.Equal(t, byte(generationViewsVersion), raw[0])
	got, err := decodeGenerationSecurityShape(raw)
	require.NoError(t, err)
	require.Equal(t, legacy, got)
	for i := range encoded {
		_, err := decodeGenerationSecurityShape(encoded[:i])
		require.Error(t, err)
	}
	stale := record.Heads[0]
	stale.PMax = GenerationHead{}
	require.False(t, h.preservedBy(stale, true))
	stale.Incomplete = true
	stale.PMax = h.PMax
	require.True(t, h.preservedBy(stale, false))
	require.False(t, stale.preservedBy(*h, true))
	// Repeated views, flags outside the first pair and reversed log order
	// cannot represent a new protected state.
	pos := len(encoded) - conflictBytes
	encoded[pos+2] |= 0x80
	_, err = decodeGenerationSecurityShape(encoded)
	require.Error(t, err)
	copy(encoded[pos:], encoded[pos-conflictBytes:pos])
	_, err = decodeGenerationSecurityShape(encoded)
	require.Error(t, err)
}

func TestContinuityAlarmBudget(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 3}
	first, err := limits.viewCapacity(nil)
	require.NoError(t, err)
	require.Equal(t, generationRecordFixedBytes+2*generationHeadBytes+3*generationRangeBytes+2+2*conflictBytes, first)
	next, err := limits.viewCapacity([]generationHead{{Log: 1, Additional: make([]HeadConflict, 3)}})
	require.NoError(t, err)
	require.Equal(t, first+3*conflictBytes, next)
	withPrefix, err := limits.viewCapacity([]generationHead{{
		Log: 1, Additional: make([]HeadConflict, 3),
		PMax: GenerationHead{Log: 1, Size: 4, Root: merkle.LeafHash([]byte("prefix"))},
	}})
	require.NoError(t, err)
	require.Equal(t, next+40, withPrefix)
	_, err = limits.viewCapacity([]generationHead{{Log: 1, Additional: make([]HeadConflict, 65534)}})
	require.ErrorIs(t, err, ErrLimit)
	_, err = (generationRecordLimits{MaxHeads: 65535}).viewCapacity(nil)
	require.ErrorIs(t, err, ErrLimit)
}
