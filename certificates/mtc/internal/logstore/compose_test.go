// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCLogCombinedTransaction(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows, catalog := []byte("log_rows"), []byte("log_catalog")
			owner := openOwner(t, driver, rows, catalog)
			first, err := logstore.New(owner, 1, [][]byte{rows}, [][]byte{catalog})
			require.NoError(t, err)
			second, err := logstore.New(owner, 2, [][]byte{rows}, [][]byte{catalog})
			require.NoError(t, err)
			require.NoError(t, first.Set(catalog, []byte("current"), []byte{1}))
			require.NoError(t, first.Set(rows, []byte("head"), []byte("complete")))
			previous := new(database.Tx)
			previous.Cmp(rows, []byte("head"), []byte("complete"))
			previous.Get(rows, []byte("head"))
			next := new(database.Tx)
			next.Cmp(catalog, []byte("current"), []byte{1})
			next.Cmp(rows, []byte("head"), nil)
			next.Set(rows, []byte("head"), []byte("genesis"))
			next.Set(catalog, []byte("current"), []byte{2})
			// The last refusal must roll back both namespaces and hide Get's
			// provisional output, despite operations already having executed.
			next.Cmp(rows, []byte("refuse"), []byte{1})
			parts := []logstore.ScopedUpdate{
				{Scope: first, Transaction: previous},
				{Scope: second, Transaction: next},
			}
			require.ErrorIs(t, logstore.UpdateTogether(context.Background(), parts...), database.ErrCompareFailed)
			require.Nil(t, previous.Operations[1].Result)
			value, err := first.Get(catalog, []byte("current"))
			require.NoError(t, err)
			require.Equal(t, []byte{1}, value)
			_, err = second.Get(rows, []byte("head"))
			require.True(t, database.IsErrNotFound(err))
			// A known comparison failure has no uncertain commit or PKI effect.
			next.Operations = next.Operations[:len(next.Operations)-1]
			require.NoError(t, logstore.UpdateTogether(context.Background(), parts...))
			require.Equal(t, []byte("complete"), previous.Operations[1].Result)
			value, err = second.Get(rows, []byte("head"))
			require.NoError(t, err)
			require.Equal(t, []byte("genesis"), value)
			value, err = first.Get(catalog, []byte("current"))
			require.NoError(t, err)
			require.Equal(t, []byte{2}, value)
			value, err = first.Get(rows, []byte("head"))
			require.NoError(t, err)
			require.Equal(t, []byte("complete"), value)
		})
	}
}

func TestMTCLogCombinedRefusals(t *testing.T) {
	rows := []byte("log_rows")
	owner := openOwner(t, "bbolt", rows)
	otherOwner := openOwner(t, "bbolt", rows)
	first, err := logstore.New(owner, 1, [][]byte{rows}, nil)
	require.NoError(t, err)
	other, err := logstore.New(otherOwner, 2, [][]byte{rows}, nil)
	require.NoError(t, err)
	a, b := new(database.Tx), new(database.Tx)
	a.Set(rows, []byte("key"), []byte{1})
	b.Set(rows, []byte("key"), []byte{2})
	parts := []logstore.ScopedUpdate{{Scope: first, Transaction: a}, {Scope: other, Transaction: b}}
	require.ErrorIs(t, logstore.UpdateTogether(context.Background(), parts...), logstore.ErrScope)
	for _, scope := range []*logstore.DB{first, other} {
		_, err := scope.Get(rows, []byte("key"))
		require.True(t, database.IsErrNotFound(err))
	}
	require.ErrorIs(t, logstore.UpdateTogether(context.Background()), logstore.ErrScope)
	require.ErrorIs(t, logstore.UpdateTogether(context.Background(), parts[0], parts[0]), logstore.ErrScope)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, logstore.UpdateTogether(canceled, parts[0]), context.Canceled)
	bad := new(database.Tx)
	bad.Set([]byte("undeclared"), []byte("key"), []byte{9})
	require.ErrorIs(t, logstore.UpdateTogether(context.Background(), parts[0],
		logstore.ScopedUpdate{Scope: first, Transaction: bad}), logstore.ErrScope)
	_, err = first.Get(rows, []byte("key"))
	require.True(t, database.IsErrNotFound(err))
}

func TestMTCFamilyJournalGenesis(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			tables := [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()}
			owner := openOwner(t, driver, tables...)
			domain, err := uuid.NewRandom()
			require.NoError(t, err)
			var scopes []*logstore.DB
			var parts []logstore.ScopedUpdate
			origins := []string{"example.test/0/1", "example.test/0/2"}
			for i, origin := range origins {
				scope, err := logstore.New(owner, uint16(i+1), tables, nil)
				require.NoError(t, err)
				tx := new(database.Tx)
				_, err = ledger.AddInitialNoSQLFamilyJournalState(tx, origin, domain)
				require.NoError(t, err)
				scopes = append(scopes, scope)
				parts = append(parts, logstore.ScopedUpdate{Scope: scope, Transaction: tx})
			}
			require.NoError(t, logstore.UpdateTogether(context.Background(), parts...))
			for i, scope := range scopes {
				journal, err := ledger.OpenLocalNoSQLJournal(scope, origins[i], 8, 65535, 65535)
				require.NoError(t, err)
				identity, err := journal.Identity()
				require.NoError(t, err)
				require.Equal(t, domain, identity.Domain)
				require.Equal(t, origins[i], identity.Origin)
				_, err = ledger.OpenLocalNoSQLJournal(scope, origins[1-i], 8, 65535, 65535)
				require.Error(t, err)
			}
			// Existing genesis cannot be overwritten, even with a new UUID.
			tx := new(database.Tx)
			_, err = ledger.AddInitialNoSQLFamilyJournalState(tx, origins[0], uuid.New())
			require.NoError(t, err)
			require.ErrorIs(t, scopes[0].Update(tx), database.ErrCompareFailed)
			for _, origin := range []string{origins[0], ""} {
				tx := new(database.Tx)
				_, err := ledger.AddInitialNoSQLFamilyJournalState(tx, origin, uuid.Nil)
				require.Error(t, err)
				require.Empty(t, tx.Operations)
			}
		})
	}
}
