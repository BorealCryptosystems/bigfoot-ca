// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

var errMTCFamilyReservationFault = errors.New("injected reservation commit failure")

// Fault injection around a real nosql transaction, never a simulated store.
type mtcFamilyReservationFault struct {
	*authoritydb.DB
	armed, after bool
	calls        int
}

func (p *mtcFamilyReservationFault) Update(tx *database.Tx) error {
	if !p.armed {
		return p.DB.Update(tx)
	}
	p.calls++
	if p.after {
		if err := p.DB.Update(tx); err != nil {
			return err
		}
	}
	return errMTCFamilyReservationFault
}

func TestMTCFamilyReservationCommitUncertainty(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, lifecycle := range []bool{false, true} {
			for _, after := range []bool{false, true} {
				name := driver + map[bool]string{false: "/issue", true: "/lifecycle"}[lifecycle] +
					map[bool]string{false: "/before", true: "/after"}[after]
				t.Run(name, func(t *testing.T) {
					owner, err := authoritydb.OpenForRole(&authoritydb.Config{
						Type: driver, DataSource: filepath.Join(t.TempDir(), "authority"),
					})
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, owner.Shutdown()) })
					probe := &mtcFamilyReservationFault{DB: owner, after: after}
					adapter, err := newMTCOrderTestDB(t, probe)
					require.NoError(t, err)
					for _, table := range ledger.NoSQLFamilyTables() {
						require.NoError(t, probe.CreateTable(table))
					}
					family := initializeMTCOrderFamily(t, probe,
						ledger.NoSQLFamilyConfig{
							CAID: []byte{1, 2, 3}, CAPublicHash: [32]byte{9}, Last: 3, Capacity: 32,
						})
					require.NoError(t, err)
					require.NoError(t, adapter.BindMTCFamily(t.Context(), family))
					order := mtcLifecycleTestOrder(t, adapter)
					binding, intent := mtcLifecycleTestBinding()
					binding.Origin = "oid/1.3.6.1.4.1.1.2.3.0.1"
					probe.armed = true
					var result *acme.Order
					if lifecycle {
						result, err = adapter.ReserveMTCLifecycleOrder(t.Context(), order.ID,
							"account", "provisioner", binding, intent, mtcLifecycleTestJTI(3), time.Now().Add(time.Hour))
					} else {
						result, err = adapter.ReserveMTCOrder(t.Context(), order.ID, "account", "provisioner", binding)
					}
					require.ErrorIs(t, err, errMTCFamilyReservationFault)
					require.Nil(t, result, "uncertain commit cannot authorize submission")
					require.Equal(t, 1, probe.calls)
					stored, err := adapter.GetOrder(t.Context(), order.ID)
					require.NoError(t, err)
					if after {
						require.Equal(t, acme.StatusProcessing, stored.Status)
						require.Equal(t, binding, *stored.MTC)
					} else {
						require.Equal(t, acme.StatusReady, stored.Status)
						require.Nil(t, stored.MTC)
					}
					require.Equal(t, 1, probe.calls, "observation must not repeat the transaction")
				})
			}
		}
	}
}
