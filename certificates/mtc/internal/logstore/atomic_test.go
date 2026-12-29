// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func openAtomicOwner(t *testing.T) (database.AtomicStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "owner")
	db, err := nosql.New(nosql.BBoltDriver, path)
	require.NoError(t, err)
	owner, ok := db.(database.AtomicStore)
	require.True(t, ok)
	return owner, path
}

func TestMTCAtomicLogScopes(t *testing.T) {
	owner, path := openAtomicOwner(t)
	defer func() {
		if owner != nil {
			require.NoError(t, owner.Close())
		}
	}()
	rows, shared := []byte("rows"), []byte("catalog")
	perLog, catalog := [][]byte{rows}, [][]byte{shared}
	layout := logstore.Layout{
		First:    1,
		Last:     65535,
		Capacity: 128,
	}
	wide := database.TransactionLimits{
		MaxKeyBytes:   64,
		MaxValueBytes: 128,
	}
	require.NoError(t, owner.Modify(t.Context(), wide, func(tx database.WriteTransaction) error {
		if err := logstore.InitializeAtomicLayout(tx, layout, perLog, catalog); err != nil {
			return err
		}
		// The owner publishes its shared role and first log's genesis with
		// the layout marker, in this same physical transaction.
		if err := tx.Set(shared, []byte("role"), []byte("guard")); err != nil {
			return err
		}
		return tx.Set(rows, []byte{1, 0, 1, 'g'}, []byte("genesis"))
	}))
	left, err := logstore.OpenAtomic(t.Context(), owner, layout, 255, perLog, catalog)
	require.NoError(t, err)
	right, err := logstore.OpenAtomic(t.Context(), owner, layout, 256, perLog, catalog)
	require.NoError(t, err)
	last, err := logstore.OpenAtomic(t.Context(), owner, layout, 65535, perLog, catalog)
	require.NoError(t, err)
	limits := database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: 8,
	}
	key := bytes.Repeat([]byte{255}, 32)
	for _, scope := range []*logstore.Atomic{left, right, last} {
		require.NoError(t, scope.Modify(t.Context(), wide, func(tx database.WriteTransaction) error {
			if err := tx.CreateTable(rows); err != nil {
				return err
			}
			return tx.Set(rows, key, bytes.Repeat([]byte{42}, 64))
		}))
	}
	require.NoError(t, left.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		return tx.Set(rows, key, []byte("local"))
	}))
	for _, order := range []database.ScanOrder{database.ScanAscending, database.ScanDescending} {
		var seen [][]byte
		require.NoError(t, left.View(t.Context(), limits, func(tx database.ReadTransaction) error {
			return tx.Scan(rows, database.ScanOptions{
				Order: order,
				Limit: 4,
			}, func(k, v []byte) (bool, error) {
				require.Equal(t, key, k)
				require.Equal(t, []byte("local"), v)
				seen = append(seen, k)
				return true, nil
			})
		}))
		require.Len(t, seen, 1)
	}
	var retained database.ReadTransaction
	require.NoError(t, right.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		retained = tx
		prefix, size, err := tx.GetPrefix(rows, key, 4)
		require.NoError(t, err)
		require.EqualValues(t, 64, size)
		require.Equal(t, bytes.Repeat([]byte{42}, 4), prefix)
		value, err := tx.Get(shared, []byte("role"))
		require.NoError(t, err)
		require.Equal(t, []byte("guard"), value)
		return nil
	}))
	_, err = retained.Get(rows, key)
	require.ErrorIs(t, err, database.ErrTransactionClosed)
	for _, invalid := range []func(database.WriteTransaction) error{
		func(tx database.WriteTransaction) error { return tx.Set([]byte("unknown"), key, []byte{1}) },
		func(tx database.WriteTransaction) error { return tx.Set(rows, bytes.Repeat([]byte{1}, 33), []byte{1}) },
		func(tx database.WriteTransaction) error { return tx.CreateTable(logstore.LayoutTable()) },
	} {
		err := left.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
			if err := tx.Set(shared, []byte("staged"), []byte{1}); err != nil {
				return err
			}
			require.Error(t, invalid(tx))
			return nil // A scope error must poison an otherwise successful callback.
		})
		require.ErrorIs(t, err, logstore.ErrScope)
	}
	require.NoError(t, left.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		_, err := tx.Get(shared, []byte("staged"))
		require.ErrorIs(t, err, database.ErrNotFound)
		return nil
	}))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, left.Modify(canceled, limits, func(database.WriteTransaction) error {
		t.Fatal("canceled callback ran")
		return nil
	}), context.Canceled)
	require.NoError(t, left.Close())
	require.NoError(t, left.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		_, err := tx.Get(rows, key)
		return err
	}))
	require.NoError(t, owner.Close())
	owner = nil
	require.Error(t, left.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		_, err := tx.Get(rows, key)
		return err
	}))
	reopened, err := nosql.New(nosql.BBoltDriver, path)
	require.NoError(t, err)
	owner = reopened.(database.AtomicStore)
	left, err = logstore.OpenAtomic(t.Context(), owner, layout, 255, perLog, catalog)
	require.NoError(t, err)
	require.NoError(t, left.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		value, err := tx.Get(rows, key)
		require.NoError(t, err)
		require.Equal(t, []byte("local"), value)
		return nil
	}))
}

func TestMTCAtomicLayoutRefusal(t *testing.T) {
	owner, _ := openAtomicOwner(t)
	defer func() { require.NoError(t, owner.Close()) }()
	rows := []byte("rows")
	perLog := [][]byte{rows}
	layout := logstore.Layout{
		First:    1,
		Last:     2,
		Capacity: 3,
	}
	limits := database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: 64,
	}
	stop := errors.New("stop before publishing genesis")
	require.ErrorIs(t, owner.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		if err := logstore.InitializeAtomicLayout(tx, layout, perLog, nil); err != nil {
			return err
		}
		return stop
	}), stop)
	_, err := logstore.OpenAtomic(t.Context(), owner, layout, 1, perLog, nil)
	require.Error(t, err)
	require.NoError(t, owner.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		return logstore.InitializeAtomicLayout(tx, layout, perLog, nil)
	}))
	require.ErrorIs(t, owner.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		return logstore.InitializeAtomicLayout(tx, layout, perLog, nil)
	}), logstore.ErrScope)
	wrong := layout
	wrong.Capacity++
	_, err = logstore.OpenAtomic(t.Context(), owner, wrong, 1, perLog, nil)
	require.ErrorIs(t, err, logstore.ErrScope)
	_, err = logstore.OpenAtomic(t.Context(), owner, layout, 3, perLog, nil)
	require.ErrorIs(t, err, logstore.ErrScope)
	_, err = logstore.OpenAtomic(t.Context(), owner, layout, 1, [][]byte{logstore.LayoutTable()}, nil)
	require.ErrorIs(t, err, logstore.ErrScope)
	legacy, _ := openAtomicOwner(t)
	defer func() { require.NoError(t, legacy.Close()) }()
	require.NoError(t, legacy.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		if err := tx.CreateTable(rows); err != nil {
			return err
		}
		return tx.Set(rows, []byte("old"), []byte("preserve"))
	}))
	require.ErrorIs(t, legacy.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		return logstore.InitializeAtomicLayout(tx, layout, perLog, nil)
	}), logstore.ErrScope)
	require.NoError(t, legacy.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		value, err := tx.Get(rows, []byte("old"))
		require.NoError(t, err)
		require.Equal(t, []byte("preserve"), value)
		found, err := tx.TableExists(logstore.LayoutTable())
		require.NoError(t, err)
		require.False(t, found)
		return nil
	}))
}
