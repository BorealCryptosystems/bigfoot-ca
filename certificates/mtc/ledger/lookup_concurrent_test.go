// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"bytes"
	"sync"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// The probe preserves every database result. It only schedules a real atomic
// append after the first intent read, before that read reaches the caller.
type intentReadProbe struct {
	*authoritydb.DB
	key   []byte
	once  sync.Once
	after func()
}

func (p *intentReadProbe) GetBounded(table, key []byte, limit int) ([]byte, error) {
	value, err := p.DB.GetBounded(table, key, limit)
	if bytes.Equal(table, ledger.NoSQLJournalTable()) && bytes.Equal(key, p.key) {
		p.once.Do(p.after)
	}
	return value, err
}

func TestNoSQLLookupAcrossAtomicAppend(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			for _, scenario := range []string{"absent", "concurrent-append", "orphan-payload"} {
				t.Run(scenario, func(t *testing.T) {
					store, _ := newDomainStore(t, driver)
					writer, err := ledger.OpenLocalNoSQLJournal(store, "example.test", 16, 65535, 65535)
					require.NoError(t, err)
					request := [32]byte{43}
					entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
					require.NoError(t, err)
					payload := []byte("public payload")
					probe := &intentReadProbe{
						DB:  store,
						key: append([]byte{'i'}, request[:]...),
						after: func() {
							if scenario != "concurrent-append" {
								return
							}
							index, err := writer.AppendAuthorizedIssuance(request,
								func(uint64) ([]byte, []byte, error) { return entry, payload, nil },
								func(uint64, []byte) error { return ledger.ErrConflict })
							require.NoError(t, err)
							require.Zero(t, index)
						},
					}
					reader, err := ledger.OpenLocalNoSQLJournal(probe, "example.test", 16, 65535, 65535)
					require.NoError(t, err)
					if scenario == "orphan-payload" {
						require.NoError(t, store.Set(ledger.NoSQLJournalTable(), append([]byte{'p'}, request[:]...), payload))
					}
					index, gotEntry, gotPayload, found, err := reader.LookupIssuance(request, 65535, 65535)
					switch scenario {
					case "concurrent-append":
						require.NoError(t, err)
						require.True(t, found)
						require.Zero(t, index)
						require.Equal(t, entry, gotEntry)
						require.Equal(t, payload, gotPayload)
					case "absent":
						require.NoError(t, err)
						require.False(t, found)
					case "orphan-payload":
						require.ErrorIs(t, err, ledger.ErrCorrupt)
						require.False(t, found)
						_, err = store.GetBounded(ledger.NoSQLJournalTable(), probe.key, 40)
						require.True(t, database.IsErrNotFound(err), "a read must not repair the orphan")
					}
				})
			}
		})
	}
}
