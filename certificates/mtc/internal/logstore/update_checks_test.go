// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCLogAuthorityChecks(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			journal, authority := []byte("journal"), []byte("authority")
			owner := openOwner(t, driver, journal, authority)
			s, err := logstore.New(owner, 1, [][]byte{journal}, nil)
			require.NoError(t, err)
			key := []byte("owner")
			require.NoError(t, owner.Set(authority, key, []byte("current")))
			tx := new(database.Tx)
			tx.Set(journal, []byte("head"), []byte("selected"))
			tx.Set(journal, []byte("position"), []byte("indexed"))
			tx.Get(journal, []byte("head"))
			checks := new(database.Tx)
			checks.Set(authority, key, []byte("forbidden"))
			require.ErrorIs(t, s.UpdateWithChecks(t.Context(), checks, tx), logstore.ErrScope)
			checks = new(database.Tx)
			checks.Cmp(authority, key, []byte("expired"))
			require.ErrorIs(t, s.UpdateWithChecks(t.Context(), checks, tx), database.ErrCompareFailed)
			require.Nil(t, tx.Operations[2].Result)
			for _, k := range []string{"head", "position"} {
				_, err = s.Get(journal, []byte(k))
				require.True(t, database.IsErrNotFound(err))
			}
			checks = new(database.Tx)
			checks.Cmp(authority, key, []byte("current"))
			checks.Cmp(authority, []byte("retired"), nil)
			require.NoError(t, s.UpdateWithChecks(t.Context(), checks, tx))
			require.Equal(t, []byte("selected"), tx.Operations[2].Result)
		})
	}
}
