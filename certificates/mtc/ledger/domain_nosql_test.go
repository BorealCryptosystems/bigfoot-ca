// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func newDomainStore(t *testing.T, engine string) (*authoritydb.DB, *authoritydb.Config) {
	t.Helper()
	cfg := &authoritydb.Config{
		Type:       engine,
		DataSource: filepath.Join(t.TempDir(), "authority"),
	}
	store, err := authoritydb.OpenForRole(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Shutdown()) })
	for _, table := range [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()} {
		require.NoError(t, store.CreateTable(table))
	}
	tx := new(database.Tx)
	_, err = ledger.AddInitialNoSQLJournalState(tx, "example.test")
	require.NoError(t, err)
	require.NoError(t, store.Update(tx))
	return store, cfg
}

func TestBorrowedJournalDomainIdentity(t *testing.T) {
	for _, engine := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			store, cfg := newDomainStore(t, engine)
			journal, err := ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
			require.NoError(t, err)
			first, err := journal.Identity()
			require.NoError(t, err)
			require.NotEqual(t, uuid.Nil, first.Domain)
			require.Equal(t, "example.test", first.Origin)
			secondStore, _ := newDomainStore(t, engine)
			other, err := ledger.OpenLocalNoSQLJournal(secondStore, first.Origin, 16, 65535, 65535)
			require.NoError(t, err)
			second, err := other.Identity()
			require.NoError(t, err)
			require.NotEqual(t, first.Domain, second.Domain)
			require.NoError(t, other.Close())
			require.NoError(t, journal.Close())
			again, err := journal.Identity()
			require.NoError(t, err, "a borrowed journal does not close its owner's database")
			require.Equal(t, first, again)
			require.NoError(t, store.Shutdown())
			_, err = journal.Identity()
			require.Error(t, err, "closing the actual owner must be observed")
			reopened, err := authoritydb.OpenForRole(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Shutdown()) }()
			journal, err = ledger.OpenLocalNoSQLJournal(reopened, first.Origin, 16, 65535, 65535)
			require.NoError(t, err)
			again, err = journal.Identity()
			require.NoError(t, err)
			require.Equal(t, first, again)
		})
	}
}

func TestBorrowedJournalDomainRefusals(t *testing.T) {
	store, _ := newDomainStore(t, "bbolt")
	key := []byte("journal-domain-v1")
	original, err := store.GetBounded(ledger.NoSQLJournalTable(), key, 49)
	require.NoError(t, err)
	journal, err := ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
	require.NoError(t, err)
	for _, name := range []string{"missing", "oversize", "version", "zero-id", "foreign-origin", "changed-open-id"} {
		t.Run(name, func(t *testing.T) {
			raw := append([]byte(nil), original...)
			switch name {
			case "missing":
				raw = nil
			case "oversize":
				raw = append(raw, 0)
			case "version":
				raw[0]++
			case "zero-id":
				clear(raw[1:17])
			case "foreign-origin":
				raw[len(raw)-1] ^= 1
			case "changed-open-id":
				raw[1] ^= 1
			}
			if raw == nil {
				require.NoError(t, store.Del(ledger.NoSQLJournalTable(), key))
			} else {
				require.NoError(t, store.Set(ledger.NoSQLJournalTable(), key, raw))
			}
			_, err := journal.Identity()
			require.Error(t, err)
			if name != "changed-open-id" {
				_, err = ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
				require.Error(t, err)
			}
			require.NoError(t, store.Set(ledger.NoSQLJournalTable(), key, original))
		})
	}
	var absent *ledger.NoSQLJournal
	_, err = absent.Identity()
	require.Error(t, err)
}
