// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func letterTree(t *testing.T, text string) *merkle.Tree {
	t.Helper()
	var leaves [][]byte
	for _, b := range []byte(text) {
		leaves = append(leaves, []byte{b})
	}
	tree, err := merkle.NewTree(leaves, uint64(len(leaves)))
	require.NoError(t, err)
	return tree
}

func TestContinuityAuthenticatedCut(t *testing.T) {
	for _, mode := range []string{"forward", "reverse", "expired", "bad-target", "extra"} {
		t.Run(mode, func(t *testing.T) {
			r := newCrossReader(t, 5)
			s, n := uint64(3), uint64(5)
			first, second := "ABG", "ABCDE"
			if mode == "reverse" {
				s, n = n, s
				first, second = second, first
			}
			if mode == "expired" {
				s = 5
				first = "ABCDF"
			}
			r.entries = letterTree(t, first)
			r.advance(t, sourceFiles, 0, s)
			v := r.verifier(t)
			r.entries = letterTree(t, second)
			age := time.Duration(0)
			if mode == "expired" {
				age = 120 * time.Second
			}
			p := r.packet(t, v, sourceFiles, 0, n, age)
			if mode != "expired" {
				path, e := letterTree(t, "ABCDE").ConsistencyProof(0, 3, 5)
				require.NoError(t, e)
				if mode == "bad-target" {
					path[len(path)-1][0] ^= 1
				}
				if mode == "extra" {
					path = append(path, merkle.Hash{})
				}
				p.Log.PreviousConsistency = path
			}
			before := r.capture(t)
			if mode == "extra" || mode == "bad-target" {
				require.ErrorIs(t, r.submit(t, v, p), ErrContinuityProof)
				require.Equal(t, before, r.capture(t))
				return
			}
			require.ErrorIs(t, v.PreviewCheckpoint(t.Context(), crossBytes(t, p)), ErrDivergence)
			require.Equal(t, before, r.capture(t))
			require.ErrorIs(t, r.submit(t, v, p), ErrDivergence)
			r.reopen(t, false)
			c, err := r.store.PendingConflict(t.Context(), 1)
			require.NoError(t, err)
			require.Equal(t, s, c.Resume.Size)
			require.Equal(t, letterTree(t, first).Root(), c.Resume.Root)
			if mode != "expired" {
				checkCut(t, c.Conflict, 3, 5, letterTree(t, "ABG").Root(), letterTree(t, "ABC").Root(), letterTree(t, "ABCDE").Root())
			}
		})
	}
}

func checkCut(t *testing.T, c HeadConflict, small, large uint64, s, derived, n merkle.Hash) {
	t.Helper()
	require.Equal(t, small, c.Size)
	require.Equal(t, large, c.SecondSize)
	require.Equal(t, s, c.First)
	require.Equal(t, derived, c.Derived)
	require.Equal(t, n, c.Second)
	require.NotZero(t, c.FirstID)
	require.NotZero(t, c.SecondID)
	path, err := c.PrefixPath()
	require.NoError(t, err)
	require.True(t, merkle.VerifyConsistency(large, 0, small, path, derived, n))
}

func checkEqualAlarm(t *testing.T, c HeadConflict, size uint64, a, b merkle.Hash) {
	t.Helper()
	require.NotZero(t, c.FirstID)
	require.NotZero(t, c.SecondID)
	c.FirstID, c.SecondID = [32]byte{}, [32]byte{}
	require.Equal(t, HeadConflict{Size: size, First: a, Second: b}, c)
}

func TestContinuityAuxiliaryTarget(t *testing.T) {
	r := newCrossReader(t, 5)
	r.advance(t, sourceFiles, 0, 5)
	v := r.verifier(t)
	p := r.packet(t, v, sourceFiles, 0, 3, 0)
	// Independently qualified C5 contradicts H5. The purported path
	// from the named N3 is missing, so N3 cannot be admitted.
	c := letterTree(t, "ABCGH").Root()
	p.Log.Cosigners = r.f.signedSize(t, 1, 5, c).Cosigners
	require.ErrorIs(t, r.submit(t, v, p), ErrDivergence)
	r.reopen(t, false)
	alarm := r.pending(t)
	require.Equal(t, uint64(5), alarm.Resume.Size)
	checkEqualAlarm(t, alarm.Conflict, 5, r.entries.Root(), c)
}
