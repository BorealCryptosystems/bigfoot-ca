// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func openOwner(t *testing.T, driver string, tables ...[]byte) *authoritydb.DB {
	t.Helper()
	owner, err := authoritydb.OpenForRole(&authoritydb.Config{
		Type: driver, DataSource: filepath.Join(t.TempDir(), "owner"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Shutdown()) })
	for _, table := range tables {
		require.NoError(t, owner.CreateTable(table))
	}
	return owner
}

func TestMTCLogScopesByteCarry(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows := []byte("log_rows")
			owner := openOwner(t, driver, rows)
			left, err := logstore.New(owner, 255, [][]byte{rows}, nil)
			require.NoError(t, err)
			right, err := logstore.New(owner, 256, [][]byte{rows}, nil)
			require.NoError(t, err)
			key := []byte{255, 255}
			require.NoError(t, left.Set(rows, key, []byte{1}))
			require.NoError(t, right.Set(rows, key, bytes.Repeat([]byte{2}, 64)))
			page, err := left.ListPage(rows, nil, 2, 8)
			require.NoError(t, err)
			require.Len(t, page, 1)
			require.Equal(t, key, page[0].Key)
			require.Equal(t, []byte{1}, page[0].Value)
			page, err = left.ListPage(rows, key, 2, 8)
			require.NoError(t, err)
			require.Empty(t, page)
			page, err = right.ListPage(rows, nil, 1, 64)
			require.NoError(t, err)
			require.Len(t, page, 1)
			require.Equal(t, bytes.Repeat([]byte{2}, 64), page[0].Value)
		})
	}
}

func TestMTCLogScopesRealStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows, catalog := []byte("log_rows"), []byte("log_catalog")
			owner := openOwner(t, driver, rows, catalog)
			first, err := logstore.New(owner, 1, [][]byte{rows}, [][]byte{catalog})
			require.NoError(t, err)
			second, err := logstore.New(owner, 2, [][]byte{rows}, [][]byte{catalog})
			require.NoError(t, err)
			last, err := logstore.New(owner, 65535, [][]byte{rows}, [][]byte{catalog})
			require.NoError(t, err)
			for _, scope := range []*logstore.DB{first, second, last} {
				require.NoError(t, scope.Set(rows, []byte("same"), []byte{1}))
			}
			require.NoError(t, second.Set(rows, []byte("same"), []byte{2}))
			require.NoError(t, last.Set(rows, []byte("same"), []byte{3}))
			for i, scope := range []*logstore.DB{first, second, last} {
				value, err := scope.Get(rows, []byte("same"))
				require.NoError(t, err)
				require.Equal(t, []byte{byte(i + 1)}, value)
			}
			// A following log has a value too large for this page. It must be
			// excluded in the driver, not loaded and filtered in the consumer.
			require.NoError(t, second.Set(rows, []byte("oversized"), bytes.Repeat([]byte{1}, 4096)))
			require.NoError(t, first.Set(rows, []byte("a"), []byte{7}))
			page, err := first.ListPage(rows, nil, 1, 8)
			require.NoError(t, err)
			require.Len(t, page, 1)
			require.Equal(t, []byte("a"), page[0].Key)
			page, err = first.ListPage(rows, page[0].Key, 2, 8)
			require.NoError(t, err)
			require.Len(t, page, 1)
			require.Equal(t, []byte("same"), page[0].Key)
			page, err = first.ListPage(rows, page[0].Key, 2, 8)
			require.NoError(t, err)
			require.Empty(t, page)
			page, err = last.ListPage(rows, nil, 2, 8)
			require.NoError(t, err)
			require.Len(t, page, 1)

			// The catalog comparison and this log's data share one transaction.
			require.NoError(t, first.Set(catalog, []byte("current"), []byte{1}))
			tx := new(database.Tx)
			tx.Cmp(catalog, []byte("current"), []byte{2})
			tx.Set(rows, []byte("refused"), []byte{9})
			require.ErrorIs(t, first.Update(tx), database.ErrCompareFailed)
			_, err = first.Get(rows, []byte("refused"))
			require.True(t, database.IsErrNotFound(err))
			tx.Operations[0].Value = []byte{1}
			require.NoError(t, first.Update(tx))
			value, err := first.Get(rows, []byte("refused"))
			require.NoError(t, err)
			require.Equal(t, []byte{9}, value)
			_, err = second.Get(rows, []byte("refused"))
			require.True(t, database.IsErrNotFound(err))

			old, swapped, err := second.CmpAndSwap(catalog, []byte("current"), []byte{1}, []byte{2})
			require.NoError(t, err)
			require.True(t, swapped)
			require.NotEmpty(t, old)
			value, err = first.Get(catalog, []byte("current"))
			require.NoError(t, err)
			require.Equal(t, []byte{2}, value)
			require.NoError(t, first.Close())
			_, err = first.Get(rows, []byte("same"))
			require.NoError(t, err, "borrowed view must not close its owner")
			require.NoError(t, owner.Shutdown())
			_, err = second.Get(rows, []byte("same"))
			require.Error(t, err, "owner closure must remain visible")
		})
	}
}

func TestMTCLogScopesOpenRealJournals(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			tables := [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()}
			owner := openOwner(t, driver, tables...)
			for i, origin := range []string{"example.test/0/1", "example.test/0/2"} {
				scope, err := logstore.New(owner, uint16(i+1), tables, nil)
				require.NoError(t, err)
				tx := new(database.Tx)
				_, err = ledger.AddInitialNoSQLJournalState(tx, origin)
				require.NoError(t, err)
				require.NoError(t, scope.Update(tx))
				journal, err := ledger.OpenLocalNoSQLJournal(scope, origin, 8, 65535, 65535)
				require.NoError(t, err)
				state, err := journal.State()
				require.NoError(t, err)
				require.Equal(t, origin, state.Origin)
				require.Zero(t, state.Size)
				_, err = ledger.OpenLocalNoSQLJournal(scope, "foreign.test/0/1", 8, 65535, 65535)
				require.Error(t, err)
			}
		})
	}
}

func TestMTCLogScopesRefuseInvalidAndCanceledWork(t *testing.T) {
	rows := []byte("log_rows")
	owner := openOwner(t, "bbolt", rows)
	for _, number := range []uint16{0, 1} {
		_, err := logstore.New(nil, number, [][]byte{rows}, nil)
		require.Error(t, err)
	}
	_, err := logstore.New(owner, 0, [][]byte{rows}, nil)
	require.Error(t, err)
	_, err = logstore.New(owner, 1, [][]byte{rows}, [][]byte{rows})
	require.Error(t, err)
	_, err = logstore.New(owner, 1, [][]byte{[]byte("not/a/table")}, nil)
	require.Error(t, err)
	scope, err := logstore.New(owner, 1, [][]byte{rows}, nil)
	require.NoError(t, err)
	_, err = scope.Get([]byte("unknown"), []byte("a"))
	require.ErrorIs(t, err, logstore.ErrScope)
	require.ErrorIs(t, scope.Set(rows, bytes.Repeat([]byte{1}, 253), []byte{1}), logstore.ErrScope)
	require.ErrorIs(t, scope.CreateTable(rows), database.ErrOpNotSupported)
	require.ErrorIs(t, scope.DeleteTable(rows), database.ErrOpNotSupported)
	_, err = scope.List(rows)
	require.ErrorIs(t, err, database.ErrOpNotSupported)
	tx := new(database.Tx)
	tx.Set(rows, []byte("a"), []byte{1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, scope.UpdateContext(ctx, tx), context.Canceled)
	_, err = scope.GetBoundedContext(ctx, rows, []byte("a"), 8)
	require.ErrorIs(t, err, context.Canceled)
	_, err = scope.ListPageContext(ctx, rows, nil, 1, 8)
	require.ErrorIs(t, err, context.Canceled)
	_, err = scope.Get(rows, []byte("a"))
	require.True(t, database.IsErrNotFound(err))
	for _, key := range [][]byte{bytes.Repeat([]byte{255}, 252), {0}, {'a', 0}} {
		require.NoError(t, scope.Set(rows, key, []byte{1}))
		_, err := scope.ListPage(rows, key, 1, 8)
		require.NoError(t, err, "exclusive boundary must not overflow the physical key limit")
	}
	var nilScope *logstore.DB
	_, err = nilScope.Get(rows, []byte("a"))
	require.ErrorIs(t, err, logstore.ErrScope)
	require.False(t, errors.Is(err, database.ErrNotFound))
}
