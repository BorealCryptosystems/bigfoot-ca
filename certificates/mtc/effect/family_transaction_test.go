// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestFamilyEffectIsolationAndOwnerGeneration(t *testing.T) {
	store := openTestStore(t, filepath.Join(t.TempDir(), "effects.db"))
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	initializeTestStore(t, store)
	limits := testLimits
	limits.MaxKeyBytes = 35
	modify := func(action func(database.WriteTransaction) error) error {
		return store.Modify(context.Background(), limits, action)
	}
	claim := testClaim()
	require.NoError(t, modify(func(tx database.WriteTransaction) error {
		_, first, err := BeginFamilyTransaction(tx, 255, claim)
		require.NoError(t, err)
		require.True(t, first)
		return nil
	}))
	require.ErrorIs(t, modify(func(tx database.WriteTransaction) error {
		_, _, err := BeginFamilyTransaction(tx, 256, claim)
		return err
	}), ErrUnresolved, "pending count remains common to the owner")
	require.ErrorIs(t, modify(func(tx database.WriteTransaction) error {
		return CompleteFamilyTransaction(tx, 256, claim, []byte("wrong log"))
	}), ErrConflict)
	require.NoError(t, modify(func(tx database.WriteTransaction) error {
		return CompleteFamilyTransaction(tx, 255, claim, []byte("exact result"))
	}))
	require.NoError(t, store.View(context.Background(), limits, func(tx database.ReadTransaction) error {
		_, found, err := LookupFamilyTransaction(tx, 256, claim.ID)
		require.NoError(t, err)
		require.False(t, found)
		_, found, err = LookupTransaction(tx, claim.ID)
		require.NoError(t, err)
		require.False(t, found, "legacy keys are not interpreted as family receipts")
		return nil
	}))
	newOwner := claim
	newOwner.Generation = 2
	require.NoError(t, modify(func(tx database.WriteTransaction) error {
		_, first, err := BeginFamilyTransaction(tx, 256, newOwner)
		require.NoError(t, err)
		require.True(t, first)
		return CompleteFamilyTransaction(tx, 256, newOwner, []byte("new owner"))
	}))
	require.ErrorIs(t, modify(func(tx database.WriteTransaction) error {
		_, _, err := BeginFamilyTransaction(tx, 257, claim)
		return err
	}), ErrConflict, "a new journal must not admit an old generation")
	require.NoError(t, modify(func(tx database.WriteTransaction) error {
		result, first, err := BeginFamilyTransaction(tx, 255, claim)
		require.NoError(t, err)
		require.False(t, first)
		require.True(t, result.Complete)
		require.Equal(t, []byte("exact result"), result.Bytes)
		return nil
	}))
	require.ErrorIs(t, modify(func(tx database.WriteTransaction) error {
		return CompleteFamilyTransaction(tx, 255, claim, []byte("changed"))
	}), ErrConflict)
	require.ErrorIs(t, modify(func(tx database.WriteTransaction) error {
		_, _, err := BeginFamilyTransaction(tx, 0, claim)
		return err
	}), ErrInvalid)
}
