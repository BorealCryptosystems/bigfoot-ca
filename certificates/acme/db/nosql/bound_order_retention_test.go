// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storeapi "github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

// Use the configured invalid-order retention and real clocks/stores.
// This does not accelerate valid-certificate retention or simulate an issuer.
func TestBoundOrderTerminalRetention(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, scenario := range []string{"plain", "successor", "missing-proof", "foreign-proof"} {
			t.Run(engine+"/"+scenario, func(t *testing.T) {
				raw, err := storeapi.New(engine, filepath.Join(t.TempDir(), "orders"))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, raw.Close()) })
				db, err := New(raw)
				require.NoError(t, err)
				roleTable := []byte("test_acme_authority_role")
				require.NoError(t, raw.CreateTable(roleTable))
				require.NoError(t, db.InitializeEmptyOrdersV3(t.Context(), OrderV3Limits{InvalidRetention: 2 * time.Second},
					roleTable, []byte("role"), []byte("test")))
				account := newBoundAccountTestAccount(t, "provisioner")
				require.NoError(t, db.CreateAccount(t.Context(), account))
				order, authzs := newReplacementTestOrder(account)
				assignment := orderAssignment()
				order.Assignment = &assignment
				order.InitialPolicyJSON = orderPolicyFixture(t)
				if scenario == "successor" {
					require.NoError(t, db.CreateOrderReplacing(t.Context(), order, authzs, order.Replaces))
				} else {
					order.Replaces = ""
					require.NoError(t, db.CreateBoundOrder(t.Context(), order, authzs))
				}
				order.Status = acme.StatusInvalid
				require.NoError(t, db.UpdateOrder(t.Context(), order))
				terminal, err := db.loadOrderV3(t.Context(), order.ID)
				require.NoError(t, err)
				require.NotNil(t, terminal.retainUntil)
				require.Equal(t, &assignment, terminal.Assignment)
				cleanupBoundRetention(t, db, false)
				_, err = db.GetOrder(t.Context(), order.ID)
				require.NoError(t, err, "order disappeared before its retention deadline")
				var successor *acme.Order
				if scenario == "successor" {
					successor, authzs = newReplacementTestOrder(account)
					successor.Assignment = &assignment
					successor.InitialPolicyJSON = orderPolicyFixture(t)
					require.NoError(t, db.CreateOrderReplacing(t.Context(), successor, authzs, order.Replaces))
				}
				proof, err := raw.Get(orderV3ProofReservationTable, []byte(order.ID))
				require.NoError(t, err)
				if scenario == "missing-proof" {
					require.NoError(t, raw.Del(orderV3ProofReservationTable, []byte(order.ID)))
				} else if scenario == "foreign-proof" {
					reservation, err := readOrderV3ProofReservation(proof, terminal)
					require.NoError(t, err)
					reservation.AccountID = "foreign-account"
					changed, err := marshalOrderJSON(reservation, maxOrderV3QuotaRecordBytes)
					require.NoError(t, err)
					require.NoError(t, raw.Set(orderV3ProofReservationTable, []byte(order.ID), changed))
				}
				deadline := terminal.retainUntil.Add(time.Second)
				timer := time.NewTimer(time.Until(deadline))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-t.Context().Done():
					t.Fatal(t.Context().Err())
				}
				refused := scenario == "missing-proof" || scenario == "foreign-proof"
				cleanupBoundRetention(t, db, refused)
				if refused {
					// Corrupt or missing proof also prevents a trusted full read.
					// Compare the exact persisted records through nosql instead.
					_, err := db.loadOrderV3(t.Context(), order.ID)
					require.Error(t, err)
					core, err := raw.Get(orderCoreV3Table, []byte(order.ID))
					require.NoError(t, err)
					state, err := raw.Get(orderStateV3Table, []byte(order.ID))
					require.NoError(t, err)
					require.Equal(t, terminal.coreRaw, core)
					require.Equal(t, terminal.stateRaw, state)
					// Restoring the exact original proof makes the same purge admissible.
					require.NoError(t, raw.Set(orderV3ProofReservationTable, []byte(order.ID), proof))
					cleanupBoundRetention(t, db, false)
				}
				for _, table := range [][]byte{orderCoreV3Table, orderStateV3Table, orderV3ProofReservationTable} {
					_, err := raw.Get(table, []byte(order.ID))
					require.True(t, storeapi.IsErrNotFound(err))
				}
				if successor != nil {
					owner, err := raw.Get(orderReplacementTable, []byte(order.Replaces))
					require.NoError(t, err)
					require.True(t, bytes.Equal(owner, []byte(successor.ID)))
					retained, err := db.GetOrder(t.Context(), successor.ID)
					require.NoError(t, err)
					require.Equal(t, &assignment, retained.Assignment)
				}
				retainedAccount, err := db.GetAccount(t.Context(), account.ID)
				require.NoError(t, err)
				require.Equal(t, account.ID, retainedAccount.ID)
			})
		}
	}
}

func cleanupBoundRetention(t *testing.T, db *DB, wantError bool) {
	t.Helper()
	// At most two orders: three calls also cross the persisted cursor boundary.
	observed := false
	for i := 0; i < 3; i++ {
		_, err := db.CleanupRetainedOrdersV3(t.Context(), 64)
		if err != nil {
			observed = true
			if !wantError {
				t.Fatal(err)
			}
			break
		}
	}
	require.Equal(t, wantError, observed)
}
