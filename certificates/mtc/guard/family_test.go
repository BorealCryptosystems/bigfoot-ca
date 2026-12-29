// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func familyCandidate(t *testing.T, s *Store, payload string, size uint64) ([32]byte, checkpoint.Candidate) {
	t.Helper()
	entries := make([][]byte, size)
	for i := range entries {
		entries[i] = []byte(payload)
	}
	tree, err := merkle.NewTree(entries, size)
	require.NoError(t, err)
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: s.origin, Size: size, Root: tree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	require.NoError(t, err)
	return id, candidate
}

func TestGuardFamilyRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	f, err := OpenFamily(path, "oid/1.3.6.1.4.1.32473.1.0.1", 3, 2, 2)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	first, err := f.Log(1)
	require.NoError(t, err)
	second, err := f.Log(2)
	require.NoError(t, err)
	third, err := f.Log(3)
	require.NoError(t, err)
	_, err = f.Log(0)
	require.Error(t, err)
	_, err = f.Log(4)
	require.Error(t, err)
	require.Error(t, first.EnableFencedProtocol())
	id1, c1 := familyCandidate(t, first, "first", 2)
	id2, c2 := familyCandidate(t, second, "second", 2)
	id3, c3 := familyCandidate(t, third, "third", 2)
	for _, s := range []*Store{first, second, third} {
		_, found, err := s.Latest()
		require.NoError(t, err)
		require.False(t, found)
	}
	_, err = second.Reserve(id2, c2, nil)
	require.ErrorIs(t, err, ErrConflict)
	_, err = first.Reserve(id1, c1, nil)
	require.NoError(t, err)
	_, err = second.Reserve(id2, c2, nil)
	require.ErrorIs(t, err, ErrConflict, "unconfirmed predecessor must not advance")
	require.NoError(t, first.Confirm(id1))
	_, err = third.Reserve(id3, c3, nil)
	require.ErrorIs(t, err, ErrConflict, "skip must not advance")
	bad := c2
	bad.PreviousSize = 1
	bad.PreviousRoot = merkle.LeafHash([]byte("foreign"))
	badID, err := bad.ID()
	require.NoError(t, err)
	_, err = second.Reserve(badID, bad, nil)
	require.Error(t, err)
	// Failed first reservation leaves neither genesis nor catalog advance.
	require.NoError(t, f.db.View(context.Background(), familyLimits(), func(tx database.ReadTransaction) error {
		current, err := f.current(tx)
		require.NoError(t, err)
		require.Equal(t, uint16(1), current)
		return f.scope(tx, nil, 2, func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			return f.emptyLog(scoped)
		})
	}))
	_, err = second.Reserve(id2, c2, nil)
	require.NoError(t, err)
	_, found, err := second.Lookup(id1)
	require.NoError(t, err)
	require.False(t, found)
	_, err = second.Reserve(id1, c1, nil)
	require.ErrorIs(t, err, checkpoint.ErrInvalid)
	_, oversized := familyCandidate(t, second, "large", 3)
	oversizedID, err := oversized.ID()
	require.NoError(t, err)
	_, err = second.Reserve(oversizedID, oversized, nil)
	require.ErrorIs(t, err, checkpoint.ErrInvalid)
	// A closed log only returns its exact durable reservation.
	old, err := first.Reserve(id1, c1, nil)
	require.NoError(t, err)
	require.True(t, old.Confirmed)
	otherID, other := familyCandidate(t, first, "different", 2)
	_, err = first.Reserve(otherID, other, nil)
	require.ErrorIs(t, err, ErrConflict)
	require.NoError(t, first.Close(), "borrowed view must not close owner")
	require.NoError(t, second.Confirm(id2))
	require.NoError(t, f.Close())
	f, err = OpenFamily(path, "oid/1.3.6.1.4.1.32473.1.0.1", 3, 2, 2)
	require.NoError(t, err)
	first, err = f.Log(1)
	require.NoError(t, err)
	old, found, err = first.Lookup(id1)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, c1, old.Candidate)
	third, err = f.Log(3)
	require.NoError(t, err)
	_, err = third.Reserve(id3, c3, nil)
	require.NoError(t, err)
}

func TestGuardFamilyConcurrentRotation(t *testing.T) {
	f, err := OpenFamily(filepath.Join(t.TempDir(), "guard.db"), "oid/1.3.6.1.4.1.32473.1.0.1", 2, 1, 1)
	require.NoError(t, err)
	defer f.Close()
	first, err := f.Log(1)
	require.NoError(t, err)
	id, candidate := familyCandidate(t, first, "first", 1)
	_, err = first.Reserve(id, candidate, nil)
	require.NoError(t, err)
	require.NoError(t, first.Confirm(id))
	second, err := f.Log(2)
	require.NoError(t, err)
	leftID, left := familyCandidate(t, second, "left", 1)
	rightID, right := familyCandidate(t, second, "right", 1)
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, c := range []checkpoint.Candidate{left, right} {
		wg.Add(1)
		go func(c checkpoint.Candidate) {
			defer wg.Done()
			<-start
			requestID, e := c.ID()
			if e == nil {
				_, e = second.Reserve(requestID, c, nil)
			}
			results <- e
		}(c)
	}
	close(start)
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			require.True(t, errors.Is(err, ErrConflict) || errors.Is(err, ErrCapacity), "%v", err)
		}
	}
	require.Equal(t, 1, success)
	_, a, err := second.Lookup(leftID)
	require.NoError(t, err)
	_, b, err := second.Lookup(rightID)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
}

func TestGuardFamilyIncompleteAndForeignState(t *testing.T) {
	f, err := OpenFamily(filepath.Join(t.TempDir(), "guard.db"), "oid/1.3.6.1.4.1.32473.1.0.1", 2, 2, 2)
	require.NoError(t, err)
	defer f.Close()
	first, err := f.Log(1)
	require.NoError(t, err)
	second, err := f.Log(2)
	require.NoError(t, err)
	id, candidate := familyCandidate(t, first, "one", 1)
	_, err = first.Reserve(id, candidate, nil)
	require.NoError(t, err)
	require.NoError(t, first.Confirm(id))
	nextID, next := familyCandidate(t, second, "next", 1)
	_, err = second.Reserve(nextID, next, nil)
	require.ErrorIs(t, err, ErrConflict, "confirmed below entry capacity must not rotate")
	require.ErrorIs(t, second.Confirm(nextID), ErrConflict)
	_, found, err := second.Lookup(nextID)
	require.NoError(t, err)
	require.False(t, found)
	// Inject corruption through the real owner's transaction, not a fake store.
	// Future reads must reject orphaned records, not expose an uncreated log.
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	require.NoError(t, f.db.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
		return f.scope(tx, tx, 2, func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
			return scoped.Set(metaBucket, originKey, []byte(second.origin))
		})
	}))
	_, _, err = second.Latest()
	require.ErrorIs(t, err, ErrCorrupt)
	_, _, err = second.Lookup(nextID)
	require.ErrorIs(t, err, ErrCorrupt)
	old, found, err := first.Lookup(id)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, candidate, old.Candidate)
}

func TestGuardFamilyLayoutRefusal(t *testing.T) {
	origin := "oid/1.3.6.1.4.1.32473.1.0.1"
	path := filepath.Join(t.TempDir(), "legacy.db")
	single, err := Open(path, origin, 2)
	require.NoError(t, err)
	id, c := familyCandidate(t, single, "legacy", 1)
	_, err = single.Reserve(id, c, nil)
	require.NoError(t, err)
	require.NoError(t, single.Close())
	_, err = OpenFamily(path, origin, 2, 2, 2)
	require.Error(t, err)
	single, err = Open(path, origin, 2)
	require.NoError(t, err)
	_, found, err := single.Lookup(id)
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, single.Close())
	path = filepath.Join(t.TempDir(), "family.db")
	family, err := OpenFamily(path, origin, 2, 2, 2)
	require.NoError(t, err)
	require.NoError(t, family.Close())
	_, err = Open(path, origin, 2)
	require.ErrorIs(t, err, ErrCorrupt)
	for _, change := range []struct {
		origin                string
		last                  uint16
		entries, reservations uint64
	}{
		{origin, 3, 2, 2}, {origin, 2, 1, 2}, {origin, 2, 2, 3},
		{"oid/1.3.6.1.4.1.32473.2.0.1", 2, 2, 2}, {origin, 2, 3, 2},
	} {
		_, err = OpenFamily(path, change.origin, change.last, change.entries, change.reservations)
		require.Error(t, err)
	}
	family, err = OpenFamily(path, origin, 2, 2, 2)
	require.NoError(t, err)
	require.NoError(t, family.Close())
}
