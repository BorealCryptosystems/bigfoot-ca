// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyOrderReservation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "authority")
			owner, err := nosql.New(driver, path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, owner.Close()) })
			adapter, err := newMTCOrderTestDB(t, owner)
			require.NoError(t, err)
			config := ledger.NoSQLFamilyConfig{
				CAID: []byte{1, 2, 3}, CAPublicHash: [32]byte{9}, Last: 3, Capacity: 32,
			}
			for _, table := range ledger.NoSQLFamilyTables() {
				require.NoError(t, owner.CreateTable(table))
			}
			family := initializeMTCOrderFamily(t, owner, config)
			order := mtcLifecycleTestOrder(t, adapter)
			binding, lifecycle := mtcLifecycleTestBinding()
			binding.Origin = "oid/1.3.6.1.4.1.1.2.3.0.1"
			_, err = adapter.ReserveMTCOrder(t.Context(), order.ID, "account", "provisioner", binding)
			require.Error(t, err, "unbound family must not become a single-log reservation")
			require.NoError(t, adapter.BindMTCFamily(t.Context(), family))
			require.Error(t, adapter.BindMTCFamily(t.Context(), family), "binding is immutable")
			for _, origin := range []string{"", "oid/1.3.6.1.4.1.1.2.3.0.2", "foreign"} {
				invalid := binding
				invalid.Origin = origin
				_, err := adapter.ReserveMTCOrder(t.Context(), order.ID, "account", "provisioner", invalid)
				require.Error(t, err)
				_, err = adapter.ReserveMTCLifecycleOrder(t.Context(), order.ID, "account", "provisioner",
					invalid, lifecycle, mtcLifecycleTestJTI(1), time.Now().Add(time.Hour))
				require.Error(t, err)
				stored, err := adapter.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusReady, stored.Status)
				require.Nil(t, stored.MTC)
			}
			reserved, err := adapter.ReserveMTCLifecycleOrder(t.Context(), order.ID, "account", "provisioner",
				binding, lifecycle, mtcLifecycleTestJTI(1), time.Now().Add(time.Hour))
			require.NoError(t, err, "refused origins must not consume the proof identifier")
			require.Equal(t, binding, *reserved.MTC)
			other := mtcLifecycleTestOrder(t, adapter)
			binding.RequestID[0]++
			_, err = adapter.ReserveMTCOrder(t.Context(), other.ID, "foreign", "provisioner", binding)
			require.Error(t, err)
			_, err = adapter.ReserveMTCOrder(t.Context(), other.ID, "account", "foreign", binding)
			require.Error(t, err)
			reserved, err = adapter.ReserveMTCOrder(t.Context(), other.ID, "account", "provisioner", binding)
			require.NoError(t, err)
			require.Equal(t, binding, *reserved.MTC)
			moved := binding
			moved.Origin = "oid/1.3.6.1.4.1.1.2.3.0.2"
			_, err = adapter.MarkMTCOrderProcessing(t.Context(), other.ID, "account", "provisioner", moved)
			require.Error(t, err)
			require.NoError(t, owner.Close())
			owner, err = nosql.New(driver, path)
			require.NoError(t, err)
			adapter = newWithExistingTables(owner)
			stored, err := adapter.GetOrder(t.Context(), other.ID)
			require.NoError(t, err)
			require.Equal(t, binding, *stored.MTC, "origin survives reopening")
			family, err = ledger.OpenLocalNoSQLFamily(t.Context(), owner, config)
			require.NoError(t, err)
			require.NoError(t, adapter.BindMTCFamily(t.Context(), family))
		})
	}
}

func initializeMTCOrderFamily(t *testing.T, owner database.DB, config ledger.NoSQLFamilyConfig) *ledger.NoSQLFamily {
	t.Helper()
	roleTable := []byte("test_mtc_family_role")
	require.NoError(t, owner.CreateTable(roleTable))
	tx := new(database.Tx)
	tx.Cmp(roleTable, []byte("role"), nil)
	tx.Set(roleTable, []byte("role"), []byte("authority"))
	family, err := ledger.InitializeLocalNoSQLFamily(t.Context(), owner, config,
		uuid.New(), [][]byte{roleTable}, tx)
	require.NoError(t, err)
	return family
}
