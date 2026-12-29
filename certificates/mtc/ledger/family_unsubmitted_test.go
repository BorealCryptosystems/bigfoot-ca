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

func TestNoSQLFamilyClosedUnsubmitted(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			origin := "oid/1.3.6.1.4.1.1.2.3.0.1"
			request := [32]byte{77}
			probe := func(id [32]byte) (bool, error) {
				return x.family.CompareClosedUnsubmitted(t.Context(), x.owner, new(database.Tx), origin, id)
			}
			closed, err := probe(request)
			require.NoError(t, err)
			require.False(t, closed, "absence in a live log is inconclusive")
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			closed, err = probe([32]byte{1})
			require.NoError(t, err)
			require.False(t, closed, "an appended request must remain completable")
			tx := new(database.Tx)
			closed, err = x.family.CompareClosedUnsubmitted(t.Context(), x.owner, tx, origin, request)
			require.NoError(t, err)
			require.True(t, closed)
			tx.Set(familyRoleTable, []byte("terminal"), []byte("invalid"))
			require.NoError(t, x.owner.UpdateContext(t.Context(), tx))
			for _, invalid := range []string{"", "foreign", origin + "0", "oid/1.3.6.1.4.1.1.2.3.0.01", "oid/1.3.6.1.4.1.1.2.3.0.3"} {
				refused := new(database.Tx)
				_, err := x.family.CompareClosedUnsubmitted(t.Context(), x.owner, refused, invalid, request)
				require.Error(t, err)
				require.Empty(t, refused.Operations)
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = x.family.CompareClosedUnsubmitted(canceled, x.owner, new(database.Tx), origin, request)
			require.ErrorIs(t, err, context.Canceled)
			_, err = x.family.CompareClosedUnsubmitted(t.Context(), x.viewOwner, new(database.Tx), origin, request)
			require.Error(t, err)
			// Inject partial tuples through the real owning store. They must
			// never be classified as absence or silently repaired.
			for _, prefix := range []byte{'i', 'p', 'c', 'd'} {
				key := append([]byte{1, 0, 1, prefix}, request[:]...)
				require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, []byte{1, 2}))
				_, err := probe(request)
				require.Error(t, err)
				require.NoError(t, x.owner.Del(ledger.NoSQLJournalTable(), key))
			}
			stale := new(database.Tx)
			closed, err = x.family.CompareClosedUnsubmitted(t.Context(), x.owner, stale, origin, request)
			require.NoError(t, err)
			require.True(t, closed)
			x.publish(t, 2, x.append(t, 2))
			x.rotate(t, 2)
			stale.Set(familyRoleTable, []byte("stale"), []byte("must-not-commit"))
			require.ErrorIs(t, x.owner.UpdateContext(t.Context(), stale), database.ErrCompareFailed)
			_, err = x.owner.Get(familyRoleTable, []byte("stale"))
			require.True(t, database.IsErrNotFound(err))
			x.reopen(t)
			closed, err = probe(request)
			require.NoError(t, err)
			require.True(t, closed)
		})
	}
}
