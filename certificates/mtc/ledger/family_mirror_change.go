// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql/database"
)

// CurrentMirrorReplacement binds a previously authenticated observation to
// its proposed replacement. PublicToken is the exact LocalPublicRecord token.
// Notes are public bytes, not credentials. The caller authenticates both
// identities and notes, stops all writers and finishes closed-log completions.
type CurrentMirrorReplacement struct {
	PreviousMirrorID     []byte
	PreviousMirrorPublic []byte
	Number               uint16
	Head                 checkpoint.State
	PreviousNote         []byte
	PublicToken          []byte
	Note                 []byte
}

// ReplaceCurrentMirror commits a same-head note replacement and invalidates
// only this log's promoted note, retaining its checked progress. The caller's
// metadata transaction (role and identity bindings) commits in the same owner.
// Caller tables must be distinct from every family table; its transaction is
// not modified. All original observations are compared before mutation.
// No append, signature, retry, new connection or historical rewrite occurs.
// An uncertain commit must be observed, not replayed.
func (f *NoSQLFamily) ReplaceCurrentMirror(ctx context.Context, owner database.DB,
	replacement CurrentMirrorReplacement, sharedTables [][]byte, metadata *database.Tx,
) (JournalIdentity, error) {
	if metadata == nil || len(sharedTables) == 0 {
		return JournalIdentity{}, ErrCorrupt
	}
	if err := f.CheckOwner(ctx, owner); err != nil {
		return JournalIdentity{}, err
	}
	allowed := make(map[string]bool, len(sharedTables))
	for _, table := range sharedTables {
		for _, reserved := range NoSQLFamilyTables() {
			if bytes.Equal(table, reserved) {
				return JournalIdentity{}, ErrCorrupt
			}
		}
		allowed[string(table)] = true
	}
	preparedMetadata := new(database.Tx)
	for _, op := range metadata.Operations {
		if op == nil || !allowed[string(op.Bucket)] {
			return JournalIdentity{}, ErrCorrupt
		}
		entry := *op
		preparedMetadata.Operations = append(preparedMetadata.Operations, &entry)
	}
	catalog, rawCatalog, err := f.read(ctx)
	if err != nil || replacement.Number != catalog.current {
		return JournalIdentity{}, errors.Join(ErrConflict, err)
	}
	limit := certificate.DefaultLimits().MaxCertificateBytes
	journal, err := f.Journal(ctx, replacement.Number, limit, limit)
	if err != nil {
		return JournalIdentity{}, err
	}
	scope, err := f.scope(ctx, replacement.Number)
	if err != nil {
		return JournalIdentity{}, err
	}
	journalTx := new(database.Tx)
	identity, head, err := AddNoSQLJournalHeadCheck(ctx, journalTx, scope,
		journal.origin, f.config.Capacity, limit, limit)
	if err != nil || identity.Domain != catalog.identity.Domain || head != replacement.Head {
		return JournalIdentity{}, errors.Join(ErrConflict, err)
	}
	if err := AddNoSQLHistoricalMirror(ctx, journalTx, scope, identity, head,
		replacement.PreviousMirrorID, replacement.PreviousMirrorPublic); err != nil {
		return JournalIdentity{}, err
	}
	observed, note, found, err := journal.PublishedCheckpoint()
	if err != nil || observed != head || found != (head.Size != 0) ||
		!bytes.Equal(note, replacement.PreviousNote) {
		return JournalIdentity{}, errors.Join(ErrConflict, err)
	}
	if head.Size == 0 {
		if len(replacement.Note) != 0 {
			return JournalIdentity{}, ErrConflict
		}
		journalTx.Cmp(noSQLJournalTable, publishedCheckpointKey, nil)
	} else if err := AddNoSQLPublishedNoteReplacement(ctx, journalTx, scope, head, replacement.Note); err != nil {
		return JournalIdentity{}, err
	}
	public, token, err := journal.LocalPublicRecord(ctx)
	if err != nil || !bytes.Equal(token, replacement.PublicToken) {
		return JournalIdentity{}, errors.Join(ErrConflict, err)
	}
	journalTx.Cmp(noSQLFamilyTable, noSQLFamilyKey, rawCatalog)
	journalTx.Cmp(noSQLJournalTable, localPublicRecordKey, token)
	if len(public.Note) != 0 {
		public.Note = nil
		wire, err := encodeLocalPublicRecord(public)
		if err != nil {
			return JournalIdentity{}, err
		}
		journalTx.Set(noSQLJournalTable, localPublicRecordKey, wire)
	}
	// Invalidate only the derived publication pair. Completed effect receipts
	// remain in the authority store; a new note requires a distinct promotion.
	_, snapshot, receipt, _, err := journal.readNoSQLPublicSnapshot()
	if err != nil {
		return JournalIdentity{}, err
	}
	journalTx.Cmp(noSQLJournalTable, noSQLPublicSnapshotKey, snapshot)
	journalTx.Cmp(noSQLJournalTable, noSQLPublicReceiptKey, receipt)
	journalTx.Del(noSQLJournalTable, noSQLPublicSnapshotKey)
	journalTx.Del(noSQLJournalTable, noSQLPublicReceiptKey)
	metadataScope, err := logstore.New(owner, replacement.Number,
		[][]byte{noSQLJournalTable, noSQLACMEOrderTable}, sharedTables)
	if err != nil {
		return JournalIdentity{}, err
	}
	if err := logstore.UpdateTogether(ctx,
		logstore.ScopedUpdate{Scope: scope, Transaction: journalTx},
		logstore.ScopedUpdate{Scope: metadataScope, Transaction: preparedMetadata},
	); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return JournalIdentity{}, errors.Join(ErrConflict, err)
		}
		return JournalIdentity{}, errors.Join(ErrUncertain, err)
	}
	return identity, nil
}
