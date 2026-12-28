// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestLegacyJournalIdentityBinding(t *testing.T) {
	for _, engine := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			store, _ := newDomainStore(t, engine)
			table, key := ledger.NoSQLJournalTable(), []byte("journal-domain-v1")
			require.NoError(t, store.Del(table, key))
			state, err := store.GetBounded(table, ledger.NoSQLJournalStateKey(), 4096)
			require.NoError(t, err)
			_, err = ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
			require.Error(t, err, "runtime opening must not bind a legacy identity")
			tx := new(database.Tx)
			id, err := ledger.AddLegacyNoSQLJournalIdentity(t.Context(), tx, store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			_, err = store.Get(table, key)
			require.True(t, database.IsErrNotFound(err), "preparation must not mutate")
			// A conflicting authority comparison must roll back the whole update.
			tx.Cmp(table, ledger.NoSQLJournalStateKey(), []byte("foreign state"))
			require.Error(t, store.UpdateContext(t.Context(), tx))
			_, err = store.Get(table, key)
			require.True(t, database.IsErrNotFound(err))
			tx = new(database.Tx)
			id, err = ledger.AddLegacyNoSQLJournalIdentity(t.Context(), tx, store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			require.NoError(t, store.UpdateContext(t.Context(), tx))
			current, err := store.GetBounded(table, ledger.NoSQLJournalStateKey(), 4096)
			require.NoError(t, err)
			require.Equal(t, state, current)
			journal, err := ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			actual, err := journal.Identity()
			require.NoError(t, err)
			require.Equal(t, id, actual)
			tx = new(database.Tx)
			_, err = ledger.AddLegacyNoSQLJournalIdentity(t.Context(), tx, store, "example.test", 16, 65535, 65535)
			require.Error(t, err)
			require.Empty(t, tx.Operations)
		})
	}
}

func TestLegacyJournalBindingRefusals(t *testing.T) {
	for _, name := range []string{"origin", "state", "published", "pending", "cancelled", "context", "transaction"} {
		t.Run(name, func(t *testing.T) {
			store, _ := newDomainStore(t, "bbolt")
			table, key := ledger.NoSQLJournalTable(), []byte("journal-domain-v1")
			require.NoError(t, store.Del(table, key))
			ctx := t.Context()
			tx := new(database.Tx)
			origin := "example.test"
			switch name {
			case "origin":
				origin = "foreign.test"
			case "state", "published":
				require.NoError(t, store.Del(table, []byte(name)))
			case "pending":
				require.NoError(t, store.Set(table, []byte(name), []byte("malformed")))
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "context":
				ctx = nil
			case "transaction":
				tx = nil
			}
			_, err := ledger.AddLegacyNoSQLJournalIdentity(ctx, tx, store, origin, 16, 65535, 65535)
			require.Error(t, err)
			if tx != nil {
				require.Empty(t, tx.Operations)
			}
			_, err = store.Get(table, key)
			require.True(t, database.IsErrNotFound(err))
		})
	}
}
