// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/stretchr/testify/require"
)

func TestGuardFencedFamilyRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
	f, err := OpenFencedFamily(path, origin, 3, 2, 2)
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			require.NoError(t, f.Close())
		}
	})
	first, err := f.Log(1)
	require.NoError(t, err)
	second, err := f.Log(2)
	require.NoError(t, err)
	third, err := f.Log(3)
	require.NoError(t, err)
	for _, store := range []*Store{first, second, third} {
		mode, err := store.FencedProtocol()
		require.NoError(t, err)
		require.True(t, mode)
		_, found, err := store.Latest()
		require.NoError(t, err)
		require.False(t, found)
	}
	id1, c1 := familyCandidate(t, first, "first", 2)
	id2, c2 := familyCandidate(t, second, "second", 2)
	id3, c3 := familyCandidate(t, third, "third", 2)
	digest1, err := ReserveDigest(id1, c1, nil)
	require.NoError(t, err)
	digest2, err := ReserveDigest(id2, c2, nil)
	require.NoError(t, err)
	digest3, err := ReserveDigest(id3, c3, nil)
	require.NoError(t, err)
	claim1 := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest1, Kind: ReserveEffectKind}
	claim2 := effect.Claim{Generation: 2, ID: [32]byte{2}, Digest: digest2, Kind: ReserveEffectKind}
	_, err = second.ReserveFenced(claim2, id2, c2, nil)
	require.ErrorIs(t, err, ErrConflict, "a future log cannot bypass its predecessor")
	_, err = first.Reserve(id1, c1, nil)
	require.ErrorIs(t, err, ErrConflict, "no local protocol fallback")
	reply, err := first.ReserveFenced(claim1, id1, c1, nil)
	require.NoError(t, err)
	_, found, err := second.LookupEffect(claim1.ID)
	require.NoError(t, err)
	require.False(t, found)
	confirmDigest, err := ConfirmDigest(id1)
	require.NoError(t, err)
	_, err = first.ConfirmFenced(effect.Claim{Generation: 1, ID: [32]byte{3}, Digest: confirmDigest, Kind: ConfirmEffectKind}, id1)
	require.NoError(t, err)
	_, err = second.ReserveFenced(claim2, id2, c2, nil)
	require.NoError(t, err)
	confirmDigest, err = ConfirmDigest(id2)
	require.NoError(t, err)
	_, err = second.ConfirmFenced(effect.Claim{Generation: 2, ID: [32]byte{4}, Digest: confirmDigest, Kind: ConfirmEffectKind}, id2)
	require.NoError(t, err)
	_, err = third.ReserveFenced(effect.Claim{Generation: 1, ID: [32]byte{5}, Digest: digest3, Kind: ReserveEffectKind}, id3, c3, nil)
	require.ErrorIs(t, err, effect.ErrConflict, "old owner refused on a new log")
	prior, err := first.ReserveFenced(claim1, id1, c1, nil)
	require.NoError(t, err)
	require.Equal(t, reply, prior, "historical exact receipt remains readable")
	require.NoError(t, f.Close())
	closed = true
	_, err = OpenFamily(path, origin, 3, 2, 2)
	require.Error(t, err, "the durable mode cannot be changed")
	f, err = OpenFencedFamily(path, origin, 3, 2, 2)
	require.NoError(t, err)
	closed = false
	first, err = f.Log(1)
	require.NoError(t, err)
	result, found, err := first.LookupEffect(claim1.ID)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, result.Complete)
	require.Equal(t, reply, result.Bytes)
}
