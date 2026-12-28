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

// AddNoSQLPublishedNoteReplacement stages an offline replacement of the public
// note for the same fully published head. The caller must authenticate both
// signatures against its explicitly approved next trust configuration and add
// AddNoSQLJournalHeadCheck to this same transaction, with all writers stopped.
// This function neither changes the tree nor invokes a signer. Readers still
// authenticate the stored note independently before exposing it.
// Discard tx on error. The caller owns its commit and the store lifetime.
func AddNoSQLPublishedNoteReplacement(ctx context.Context, tx *database.Tx,
	store database.ContextBoundedReader, head checkpoint.State, note []byte,
) error {
	if ctx == nil || tx == nil || nilNoSQLDependency(store) || head.Size == 0 ||
		len(note) == 0 || len(note) > maxPublishedCheckpointBytes-stateBytes {
		return ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	wire := append(encodeNoSQLPublished(head), note...)
	decoded, _, err := decodePublishedCheckpoint(head.Origin, wire)
	if err != nil || decoded != head {
		return errors.Join(err, ErrConflict)
	}
	previous, err := store.GetBoundedContext(ctx, noSQLJournalTable,
		publishedCheckpointKey, maxPublishedCheckpointBytes)
	if err != nil {
		return err
	}
	observed, _, err := decodePublishedCheckpoint(head.Origin, previous)
	if err != nil || observed != head {
		return errors.Join(err, ErrConflict)
	}
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey, encodeNoSQLPublished(head))
	tx.Cmp(noSQLJournalTable, publishedCheckpointKey, bytes.Clone(previous))
	tx.Set(noSQLJournalTable, publishedCheckpointKey, wire)
	return ctx.Err()
}
