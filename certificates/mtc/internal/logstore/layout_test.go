// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCLogLayoutPublication(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			tables := [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()}
			owner := openOwner(t, driver, append(tables, logstore.LayoutTable())...)
			layout := logstore.Layout{First: 1, Last: 2, Capacity: 8}
			_, err := logstore.Open(ctx, owner, layout, 1, tables, nil)
			require.True(t, database.IsErrNotFound(err))
			tx := new(database.Tx)
			require.NoError(t, logstore.AddLayoutInitialization(ctx, tx, owner, layout, tables))
			_, err = ledger.AddInitialNoSQLJournalState(tx, "example.test/0/1")
			require.NoError(t, err)
			publisher, err := logstore.New(owner, 1, tables, [][]byte{logstore.LayoutTable()})
			require.NoError(t, err)
			// A failed owner publication leaves neither a marker nor genesis.
			tx.Cmp(logstore.LayoutTable(), []byte("refuse"), []byte{1})
			require.ErrorIs(t, publisher.UpdateContext(ctx, tx), database.ErrCompareFailed)
			_, err = logstore.Open(ctx, owner, layout, 1, tables, nil)
			require.True(t, database.IsErrNotFound(err))
			_, err = publisher.Get(ledger.NoSQLJournalTable(), ledger.NoSQLJournalStateKey())
			require.True(t, database.IsErrNotFound(err))
			// This failure is a proven comparison refusal, not an uncertain
			// commit or signing effect; build a fresh publication transaction.
			tx = new(database.Tx)
			require.NoError(t, logstore.AddLayoutInitialization(ctx, tx, owner, layout, tables))
			_, err = ledger.AddInitialNoSQLJournalState(tx, "example.test/0/1")
			require.NoError(t, err)
			require.NoError(t, publisher.UpdateContext(ctx, tx))
			scope, err := logstore.Open(ctx, owner, layout, 1, tables, nil)
			require.NoError(t, err)
			_, err = logstore.Open(ctx, owner, layout, 1,
				append(append([][]byte(nil), tables...), logstore.LayoutTable()), nil)
			require.ErrorIs(t, err, logstore.ErrScope)
			journal, err := ledger.OpenLocalNoSQLJournal(scope, "example.test/0/1", 8, 65535, 65535)
			require.NoError(t, err)
			state, err := journal.State()
			require.NoError(t, err)
			require.Zero(t, state.Size)
			require.ErrorIs(t, logstore.AddLayoutInitialization(ctx, new(database.Tx), owner, layout, tables), logstore.ErrScope)
			for _, number := range []uint16{0, 3} {
				_, err := logstore.Open(ctx, owner, layout, number, tables, nil)
				require.ErrorIs(t, err, logstore.ErrScope)
			}
			layout.Capacity++
			_, err = logstore.Open(ctx, owner, layout, 1, tables, nil)
			require.ErrorIs(t, err, logstore.ErrScope)
		})
	}
}

func TestMTCLogLayoutRefusesMixedStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows := []byte("old_log")
			owner := openOwner(t, driver, rows, logstore.LayoutTable())
			layout := logstore.Layout{First: 1, Last: 65535, Capacity: 1<<48 - 1}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			tx := new(database.Tx)
			require.ErrorIs(t, logstore.AddLayoutInitialization(ctx, tx, owner, layout, [][]byte{rows}), context.Canceled)
			require.Empty(t, tx.Operations)
			require.NoError(t, owner.Set(rows, []byte{0, 1, 0, 255}, []byte("original")))
			require.ErrorIs(t, logstore.AddLayoutInitialization(context.Background(), tx, owner, layout, [][]byte{rows}), logstore.ErrScope)
			require.Empty(t, tx.Operations)
			actual, err := owner.Get(rows, []byte{0, 1, 0, 255})
			require.NoError(t, err)
			require.Equal(t, "original", string(actual))
			_, err = logstore.Open(context.Background(), owner, layout, 1, [][]byte{rows}, nil)
			require.True(t, database.IsErrNotFound(err))
		})
	}
}

func TestMTCLogLayoutRefusesMalformedMarker(t *testing.T) {
	rows := []byte("log")
	owner := openOwner(t, "bbolt", rows, logstore.LayoutTable())
	layout := logstore.Layout{First: 1, Last: 2, Capacity: 1}
	for _, value := range [][]byte{{}, {1}, make([]byte, 14)} {
		require.NoError(t, owner.Set(logstore.LayoutTable(), []byte("layout"), value))
		_, err := logstore.Open(context.Background(), owner, layout, 1, [][]byte{rows}, nil)
		require.Error(t, err)
	}
	for _, invalid := range []logstore.Layout{{}, {First: 2, Last: 3, Capacity: 1}, {First: 1, Last: 1, Capacity: 1}, {First: 1, Last: 2, Capacity: 1 << 48}} {
		require.ErrorIs(t, logstore.AddLayoutInitialization(context.Background(), new(database.Tx), owner, invalid, [][]byte{rows}), logstore.ErrScope)
	}
}
