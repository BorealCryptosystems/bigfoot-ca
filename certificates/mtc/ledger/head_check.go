// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/smallstep/nosql/database"
)

// AddNoSQLJournalHeadCheck validates an existing, fully published journal and
// adds conditional reads to the caller's metadata transaction. All writers
// must be stopped. It neither acquires process ownership nor writes any log
// record. Discard tx on error; the caller must compare its authority identity
// and commit its metadata update in the same transaction. The returned head
// is an observation, not authorization for signing or public distribution.
func AddNoSQLJournalHeadCheck(ctx context.Context, tx *database.Tx, store database.DB,
	origin string, maxEntries uint64, maxEntryBytes, maxPayloadBytes int,
) (JournalIdentity, checkpoint.State, error) {
	if ctx == nil || tx == nil || nilNoSQLDependency(store) {
		return JournalIdentity{}, checkpoint.State{}, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return JournalIdentity{}, checkpoint.State{}, err
	}
	owner, ownerOK := store.(boundedJournalDB)
	points, pointsOK := store.(database.ContextBoundedReader)
	pages, pagesOK := store.(database.ContextPager)
	if !ownerOK || !pointsOK || !pagesOK {
		return JournalIdentity{}, checkpoint.State{}, database.ErrOpNotSupported
	}
	reader := identityBindingReader{boundedJournalDB: owner, ctx: ctx, points: points, pages: pages}
	rows := []struct {
		key   []byte
		limit int
		value []byte
	}{
		{key: noSQLStateKey, limit: maxNoSQLStateBytes},
		{key: noSQLPublishedKey, limit: stateBytes},
		{key: noSQLPendingKey, limit: preparedBytes},
		{key: domainKey, limit: domainRecordBytes},
	}
	read := func(key []byte, limit int) ([]byte, error) {
		value, err := reader.GetBounded(noSQLJournalTable, key, limit)
		if bytes.Equal(key, noSQLPendingKey) && database.IsErrNotFound(err) {
			return nil, nil
		}
		return value, err
	}
	for i := range rows {
		value, err := read(rows[i].key, rows[i].limit)
		if err != nil {
			return JournalIdentity{}, checkpoint.State{}, err
		}
		rows[i].value = bytes.Clone(value)
	}
	// Inspection is independent of the physical driver. No runtime fence or
	// writer is admitted by this read-only, offline operation.
	journal, err := openNoSQLJournal(reader, origin, maxEntries, maxEntryBytes, maxPayloadBytes, false)
	if err != nil {
		return JournalIdentity{}, checkpoint.State{}, err
	}
	identity, err := journal.Identity()
	if err != nil {
		return JournalIdentity{}, checkpoint.State{}, err
	}
	head, err := journal.State()
	if err != nil {
		return JournalIdentity{}, checkpoint.State{}, err
	}
	published, err := journal.Published()
	if err != nil || published != head {
		return JournalIdentity{}, checkpoint.State{}, errors.Join(ErrCorrupt, err)
	}
	if _, pending, err := journal.Pending(); err != nil || pending {
		return JournalIdentity{}, checkpoint.State{}, errors.Join(ErrCorrupt, err)
	}
	for _, row := range rows {
		value, err := read(row.key, row.limit)
		if err != nil || !bytes.Equal(value, row.value) {
			return JournalIdentity{}, checkpoint.State{}, errors.Join(ErrCorrupt, err)
		}
		tx.Cmp(noSQLJournalTable, row.key, row.value)
	}
	if err := ctx.Err(); err != nil {
		return JournalIdentity{}, checkpoint.State{}, err
	}
	return identity, head, nil
}
