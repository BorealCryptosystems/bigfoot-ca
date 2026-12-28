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

func TestNoSQLJournalHeadConditionalCheck(t *testing.T) {
	for _, engine := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			store, _ := newDomainStore(t, engine)
			table, domain := ledger.NoSQLJournalTable(), []byte("journal-domain-v1")
			original, err := store.GetBounded(table, domain, 49)
			require.NoError(t, err)
			tx := new(database.Tx)
			identity, head, err := ledger.AddNoSQLJournalHeadCheck(t.Context(), tx, store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			require.Zero(t, head.Size)
			tx.Set(table, []byte("operation-test"), []byte("committed"))
			require.NoError(t, store.UpdateContext(t.Context(), tx))
			tx = new(database.Tx)
			again, _, err := ledger.AddNoSQLJournalHeadCheck(t.Context(), tx, store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			require.Equal(t, identity, again)
			tx.Set(table, []byte("operation-test"), []byte("must not commit"))
			require.NoError(t, store.Set(table, []byte("pending"), []byte("concurrent change")))
			require.Error(t, store.UpdateContext(t.Context(), tx))
			retained, err := store.Get(table, []byte("operation-test"))
			require.NoError(t, err)
			require.Equal(t, []byte("committed"), retained)
			_, _, err = ledger.AddNoSQLJournalHeadCheck(t.Context(), new(database.Tx), store, "example.test", 16, 65535, 65535)
			require.Error(t, err, "a malformed pending checkpoint cannot be treated as quiescent")
			require.NoError(t, store.Del(table, []byte("pending")))
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			_, _, err = ledger.AddNoSQLJournalHeadCheck(cancelled, new(database.Tx), store, "example.test", 16, 65535, 65535)
			require.ErrorIs(t, err, context.Canceled)
			_, _, err = ledger.AddNoSQLJournalHeadCheck(t.Context(), new(database.Tx), store, "foreign.test", 16, 65535, 65535)
			require.Error(t, err)
			current, err := store.GetBounded(table, domain, 49)
			require.NoError(t, err)
			require.Equal(t, original, current)
		})
	}
}
