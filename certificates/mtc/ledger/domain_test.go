// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestJournalDomainIdentity(t *testing.T) {
	f := newJournalStorageFixture(t)
	first, err := f.journal.Identity()
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, first.Domain)
	require.Equal(t, "example.test", first.Origin)
	other, err := Open(filepath.Join(t.TempDir(), "other.db"), first.Origin, 16)
	require.NoError(t, err)
	second, err := other.Identity()
	require.NoError(t, err)
	require.NotEqual(t, first.Domain, second.Domain, "an origin is not a storage-domain identifier")
	require.NoError(t, other.Close())
	f.reopen(t)
	again, err := f.journal.Identity()
	require.NoError(t, err)
	require.Equal(t, first, again)
}

func TestJournalDomainRefusals(t *testing.T) {
	for _, name := range []string{"missing", "oversize", "version", "zero-id", "variant", "foreign-origin", "changed-open-id"} {
		t.Run(name, func(t *testing.T) {
			f := newJournalStorageFixture(t)
			original, err := f.journal.Identity()
			require.NoError(t, err)
			var damaged []byte
			require.NoError(t, f.journal.write(func(tx database.WriteTransaction) error {
				raw, err := journalBoundedRecord(tx, metaBucket, domainKey, domainRecordBytes)
				if err != nil {
					return err
				}
				switch name {
				case "missing":
					return tx.Del(metaBucket, domainKey)
				case "oversize":
					raw = append(raw, 0)
				case "version":
					raw[0]++
				case "zero-id":
					clear(raw[1:17])
				case "variant":
					raw[9] = 0
				case "foreign-origin":
					raw[len(raw)-1] ^= 1
				case "changed-open-id":
					raw[1] ^= 1
				}
				damaged = append([]byte(nil), raw...)
				return tx.Set(metaBucket, domainKey, raw)
			}))
			_, err = f.journal.Identity()
			require.Error(t, err)
			require.NoError(t, f.journal.Close())
			f.journal = nil
			opened, err := Open(f.path, original.Origin, 16)
			if name == "changed-open-id" {
				// The independently retained identity is the admission pin. A
				// self-consistent replacement cannot authenticate itself.
				require.NoError(t, err)
				changed, err := opened.Identity()
				require.NoError(t, err)
				require.NotEqual(t, original, changed)
				require.NoError(t, opened.Close())
				return
			}
			require.Error(t, err)
			require.Nil(t, opened)
			store, err := openJournalStore(f.path)
			require.NoError(t, err)
			defer func() { require.NoError(t, store.Close()) }()
			require.NoError(t, store.View(t.Context(), database.TransactionLimits{
				MaxKeyBytes:   32,
				MaxValueBytes: journalRecordLimit,
			}, func(tx database.ReadTransaction) error {
				raw, err := tx.Get(metaBucket, domainKey)
				if name == "missing" {
					require.True(t, database.IsErrNotFound(err))
					return nil
				}
				require.NoError(t, err)
				require.Equal(t, damaged, raw, "opening must not repair an identity")
				return nil
			}))
		})
	}
	var absent *Journal
	_, err := absent.Identity()
	require.Error(t, err)
}
