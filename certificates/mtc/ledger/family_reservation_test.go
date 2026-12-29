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

func TestNoSQLFamilyReservationComparison(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			ctx := t.Context()
			table := []byte("test_order_reservations")
			require.NoError(t, x.owner.CreateTable(table))
			require.Error(t, ledger.RequireNoLocalFamily(ctx, x.owner))
			tx := new(database.Tx)
			require.NoError(t, x.family.CompareCurrent(ctx, x.owner, tx, "oid/1.3.6.1.4.1.1.2.3.0.1"))
			tx.Cmp(table, []byte("first"), nil)
			tx.Set(table, []byte("first"), []byte("origin-1"))
			require.NoError(t, x.owner.UpdateContext(ctx, tx))

			stale := new(database.Tx)
			require.NoError(t, x.family.CompareCurrent(ctx, x.owner, stale, "oid/1.3.6.1.4.1.1.2.3.0.1"))
			stale.Set(table, []byte("stale"), []byte("must-not-commit"))
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			require.ErrorIs(t, x.owner.UpdateContext(ctx, stale), database.ErrCompareFailed)
			_, err := x.owner.Get(table, []byte("stale"))
			require.True(t, database.IsErrNotFound(err), "%v", err)
			value, err := x.owner.Get(table, []byte("first"))
			require.NoError(t, err)
			require.Equal(t, []byte("origin-1"), value)
			for _, origin := range []string{"", "oid/1.3.6.1.4.1.1.2.3.0.1", "oid/1.3.6.1.4.1.1.2.3.0.3", "foreign"} {
				refused := new(database.Tx)
				require.Error(t, x.family.CompareCurrent(ctx, x.owner, refused, origin))
				require.Empty(t, refused.Operations)
			}
			current := new(database.Tx)
			require.NoError(t, x.family.CompareCurrent(ctx, x.owner, current, "oid/1.3.6.1.4.1.1.2.3.0.2"))
			require.NoError(t, x.owner.UpdateContext(ctx, current))
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			require.ErrorIs(t, x.family.CompareCurrent(canceled, x.owner, new(database.Tx), "oid/1.3.6.1.4.1.1.2.3.0.2"), context.Canceled)
			require.Error(t, x.family.CheckOwner(ctx, x.viewOwner))
			require.Error(t, x.family.CompareCurrent(ctx, x.viewOwner, new(database.Tx), "oid/1.3.6.1.4.1.1.2.3.0.2"))
			require.Error(t, x.family.CheckOwner(nil, x.owner))
		})
	}
}

func TestNoSQLFamilyReferenceRequiresExactOrigin(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	j, err := x.family.Journal(t.Context(), 1, 65535, 65535)
	require.NoError(t, err)
	for _, origin := range []string{"", "oid/1.3.6.1.4.1.1.2.3.0.2", "foreign"} {
		ref := familyRequestRef()
		ref.Origin = origin
		require.Error(t, j.BindACMEOrder(ref, 1))
		_, found, err := x.family.RequestLog(t.Context(), ref.RequestID)
		require.NoError(t, err)
		require.False(t, found)
	}
	ref := familyRequestRef()
	require.NoError(t, j.BindACMEOrder(ref, 1))
	refs, err := j.ACMEOrdersAfter([32]byte{}, 2)
	require.NoError(t, err)
	require.Equal(t, []ledger.ACMEOrderRef{ref}, refs)
}
