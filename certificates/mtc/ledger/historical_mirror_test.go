// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestNoSQLHistoricalMirrorBindings(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			x.publish(t, 1, x.append(t, 1))
			replacement := mirrorReplacement(t, x, 1)
			_, err := x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, [][]byte{familyRoleTable}, mirrorRoleChange("mtc-authority"))
			require.NoError(t, err)
			j, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			old, found, err := j.HistoricalMirror(t.Context(), x.mirrorID)
			require.NoError(t, err)
			require.True(t, found)
			old.ID[0] ^= 1
			old.Public[0] ^= 1
			again, found, err := j.HistoricalMirror(t.Context(), x.mirrorID)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, x.mirrorID, again.ID)
			require.Equal(t, x.mirrorSigner.Public().Bytes(), again.Public)
			_, found, err = j.HistoricalMirror(t.Context(), []byte{9})
			require.NoError(t, err)
			require.False(t, found)
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			_, _, err = j.HistoricalMirror(canceled, x.mirrorID)
			require.ErrorIs(t, err, context.Canceled)
			table := []byte("bigfoot_mtc_journal_v1")
			scope, err := logstore.New(x.owner, 1, [][]byte{table}, nil)
			require.NoError(t, err)
			hash := sha256.Sum256(x.mirrorID)
			key := append([]byte("historical-mirror-v1/"), hash[:]...)
			raw, err := scope.Get(table, key)
			require.NoError(t, err)
			var record struct {
				Version int                     `json:"version"`
				Journal ledger.JournalIdentity  `json:"journal"`
				Mirror  ledger.HistoricalMirror `json:"mirror"`
			}
			require.NoError(t, json.Unmarshal(raw, &record))
			for _, field := range []string{"version", "origin", "id", "key", "size", "prefix"} {
				t.Run(field, func(t *testing.T) {
					changed := record
					switch field {
					case "version":
						changed.Version++
					case "origin":
						changed.Journal.Origin += "-foreign"
					case "id":
						changed.Mirror.ID = []byte{9}
					case "key":
						changed.Mirror.Public = []byte("invalid public key")
					case "size":
						changed.Mirror.Through = 0
					case "prefix":
						changed.Mirror.Through++
					}
					corrupt, err := json.Marshal(changed)
					require.NoError(t, err)
					require.NoError(t, scope.Set(table, key, corrupt))
					_, _, err = j.HistoricalMirror(t.Context(), x.mirrorID)
					require.ErrorIs(t, err, ledger.ErrCorrupt)
					require.NoError(t, scope.Set(table, key, raw))
				})
			}
			identity, err := j.Identity()
			require.NoError(t, err)
			other, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			tx := new(database.Tx)
			err = ledger.AddNoSQLHistoricalMirror(t.Context(), tx, scope, identity, replacement.Head, x.mirrorID, other.Public().(*mldsa.PublicKey).Bytes())
			require.ErrorIs(t, err, ledger.ErrConflict)
			require.Empty(t, tx.Operations)
			x.reopen(t)
			j, err = x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			restored, found, err := j.HistoricalMirror(t.Context(), x.mirrorID)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, again, restored)
		})
	}
}
