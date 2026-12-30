// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestBoundSQLJournalAuthority(t *testing.T) {
	runClassicSQLFinalization(t, func(t *testing.T, db *DB) {
		ctx := t.Context()
		active, err := db.BoundFinalizationV3Active()
		require.Error(t, err)
		require.False(t, active)
		require.NoError(t, db.StartClassicSQLFinalizer(ctx, "bound-journal"))
		t.Cleanup(func() { require.NoError(t, db.StopClassicSQLFinalizer(context.Background())) })
		active, err = db.BoundFinalizationV3Active()
		require.NoError(t, err)
		require.True(t, active)
		// The old unbound local protocol must not become usable on SQL.
		local, err := db.ClassicLocalV3Active()
		require.NoError(t, err)
		require.False(t, local)
		table := []byte("bound_journal_" + uuid.NewString())
		require.NoError(t, db.db.CreateTable(table))
		t.Cleanup(func() { require.NoError(t, db.db.DeleteTable(table)) })
		key := []byte("effect")
		write := func() *database.Tx {
			tx := new(database.Tx)
			tx.Cmp(table, key, nil)
			tx.Set(table, key, []byte("committed"))
			return tx
		}
		absent := func() {
			_, err := db.db.Get(table, key)
			require.True(t, database.IsErrNotFound(err))
		}
		assignment := orderAssignment()
		require.Error(t, db.updateClassicJournal(ctx, write(), nil))
		absent()
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		require.ErrorIs(t, db.updateClassicJournal(cancelled, write(), &assignment), context.Canceled)
		absent()
		require.NoError(t, db.updateClassicJournal(ctx, write(), &assignment))
		value, err := db.db.Get(table, key)
		require.NoError(t, err)
		require.Equal(t, []byte("committed"), value)
		require.NoError(t, db.db.Del(table, key))
		require.NoError(t, db.StopClassicSQLFinalizer(ctx))
		require.Error(t, db.updateClassicJournal(ctx, write(), &assignment))
		absent()
	})
}

// Delay only the selected real NoSQL batch until the authorization expires.
// The order remains valid, so the earlier authorization deadline must win.
type journalDeadlineBarrier struct {
	*classicBarrierCommitLost
	deadline time.Time
	result   error
}

func (b *journalDeadlineBarrier) Update(tx *database.Tx) error {
	time.Sleep(time.Until(b.deadline.Add(100 * time.Millisecond)))
	b.result = b.DB.Update(tx)
	return b.result
}

func TestBoundSQLServerDeadline(t *testing.T) {
	runClassicSQLFinalization(t, func(t *testing.T, db *DB) {
		ctx := t.Context()
		require.NoError(t, db.StartClassicSQLFinalizer(ctx, "deadline"))
		t.Cleanup(func() { require.NoError(t, db.StopClassicSQLFinalizer(context.Background())) })
		for _, stage := range []string{"reserve", "start"} {
			t.Run(stage, func(t *testing.T) {
				assignment := orderAssignment()
				deadline := time.Now().UTC().Add(2 * time.Second)
				id := seedAssignedSQLOrder(t, db, &assignment, deadline)
				fixture := classicSQLTestIntent(t, ClassicSQLFinalizerOwner{}, id)
				input := acme.ClassicLocalFinalizationIntent{
					OrderID: id, AccountID: fixture.AccountID, ProvisionerID: fixture.ProvisionerID,
					CSR: fixture.CSR, IssuerFingerprint: fixture.IssuerFingerprint, Serial: fixture.Serial,
					Assignment: &assignment, CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
				}
				original := db.db
				defer func() { db.db = original }()
				barrier := &journalDeadlineBarrier{classicBarrierCommitLost: &classicBarrierCommitLost{DB: original}, deadline: deadline}
				if stage == "reserve" {
					db.db = barrier
				}
				_, digest, err := db.ReserveClassicLocalFinalization(ctx, input)
				if stage == "reserve" {
					require.Error(t, err)
					for _, table := range [][]byte{classicFinalizationTable, classicFinalizationSerialTable} {
						key := id
						if string(table) == string(classicFinalizationSerialTable) {
							key = input.Serial
						}
						_, err = original.Get(table, []byte(key))
						require.True(t, database.IsErrNotFound(err))
					}
				} else {
					require.NoError(t, err)
					db.db = barrier
					require.ErrorIs(t, db.BeginClassicLocalSigning(ctx, input, digest), acme.ErrClassicLocalSigningDenied)
				}
				require.ErrorIs(t, barrier.result, database.ErrTimeConditionFailed)
				_, err = original.Get(classicFinalizationStartedTable, []byte(id))
				require.True(t, database.IsErrNotFound(err))
				order, err := db.loadOrderV3(ctx, id)
				require.NoError(t, err)
				if stage == "reserve" {
					require.Equal(t, acme.StatusReady, order.Status)
				} else {
					require.Equal(t, acme.StatusProcessing, order.Status)
				}
			})
		}
	})
}
