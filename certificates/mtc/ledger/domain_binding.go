// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// The existing journal validator uses bounded reads. Bind them to the caller's
// context for this offline operation without opening another store or changing
// the runtime journal API. Missing context capabilities are refused.
type identityBindingReader struct {
	boundedJournalDB
	ctx    context.Context
	points database.ContextBoundedReader
	pages  database.ContextPager
}

func (r identityBindingReader) GetBounded(table, key []byte, limit int) ([]byte, error) {
	return r.points.GetBoundedContext(r.ctx, table, key, limit)
}

func (r identityBindingReader) ListPage(table, after []byte, limit, maxValueBytes int) ([]*database.Entry, error) {
	return r.pages.ListPageContext(r.ctx, table, after, limit, maxValueBytes)
}

// AddLegacyNoSQLJournalIdentity prepares the first UUID of an existing journal.
// It is strictly local maintenance with every writer stopped. The caller must
// authenticate the old authority role and add its conditional update to the
// same transaction. This function neither commits nor returns a runtime handle.
// Any existing domain, malformed state or concurrent head change is refused.
// Discard tx on error. No entry, checkpoint, proof or counter is rewritten.
func AddLegacyNoSQLJournalIdentity(ctx context.Context, tx *database.Tx, store database.DB,
	origin string, maxEntries uint64, maxEntryBytes, maxPayloadBytes int,
) (JournalIdentity, error) {
	if ctx == nil || tx == nil || nilNoSQLDependency(store) {
		return JournalIdentity{}, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return JournalIdentity{}, err
	}
	owner, ok := store.(boundedJournalDB)
	if !ok {
		return JournalIdentity{}, ErrCorrupt
	}
	points, pointsOK := store.(database.ContextBoundedReader)
	pages, pagesOK := store.(database.ContextPager)
	if !pointsOK || !pagesOK {
		return JournalIdentity{}, database.ErrOpNotSupported
	}
	bounded := identityBindingReader{
		boundedJournalDB: owner,
		ctx:              ctx,
		points:           points,
		pages:            pages,
	}
	if _, err := bounded.GetBounded(noSQLJournalTable, domainKey, domainRecordBytes); !database.IsErrNotFound(err) {
		return JournalIdentity{}, errors.Join(ErrCorrupt, err)
	}
	type observation struct {
		table, key []byte
		limit      int
		optional   bool
		value      []byte
	}
	rows := []observation{
		{table: noSQLJournalTable, key: noSQLStateKey, limit: maxNoSQLStateBytes},
		{table: noSQLJournalTable, key: noSQLPublishedKey, limit: stateBytes},
		{table: noSQLJournalTable, key: noSQLPendingKey, limit: preparedBytes, optional: true},
		{table: noSQLJournalTable, key: noSQLLandmarkLatestKey, limit: 8},
		{table: noSQLACMEOrderTable, key: noSQLACMECountKey, limit: 8},
	}
	read := func(row observation) ([]byte, error) {
		value, err := bounded.GetBounded(row.table, row.key, row.limit)
		if row.optional && database.IsErrNotFound(err) {
			return nil, nil
		}
		return value, err
	}
	for i := range rows {
		value, err := read(rows[i])
		if err != nil {
			return JournalIdentity{}, errors.Join(ErrCorrupt, err)
		}
		rows[i].value = bytes.Clone(value)
	}
	journal, err := inspectNoSQLJournal(bounded, origin, maxEntries, maxEntryBytes, maxPayloadBytes, false)
	if err != nil {
		return JournalIdentity{}, err
	}
	state, err := journal.State()
	if err != nil || state.Size > maxEntries {
		return JournalIdentity{}, errors.Join(ErrCorrupt, err)
	}
	if _, _, err := journal.Pending(); err != nil {
		return JournalIdentity{}, err
	}
	for _, row := range rows {
		current, err := read(row)
		if err != nil || !bytes.Equal(current, row.value) {
			return JournalIdentity{}, errors.Join(ErrCorrupt, err)
		}
	}
	raw, err := newJournalDomain(origin)
	if err != nil {
		return JournalIdentity{}, err
	}
	id, err := parseJournalDomain(raw, origin)
	if err != nil {
		return JournalIdentity{}, err
	}
	if err := ctx.Err(); err != nil {
		return JournalIdentity{}, err
	}
	for _, row := range rows {
		tx.Cmp(row.table, row.key, row.value)
	}
	tx.Cmp(noSQLJournalTable, domainKey, nil)
	tx.Set(noSQLJournalTable, domainKey, raw)
	return JournalIdentity{
		Domain: id,
		Origin: origin,
	}, nil
}
