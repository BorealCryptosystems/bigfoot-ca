// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// LookupIssuance distinguishes an absent request from a corrupt partial
// append. Both the entry and unsigned certificate are bounded before being
// copied out of the independent journal for SQL effect reconciliation.
func (j *Journal) LookupIssuance(requestID [32]byte,
	maxEntryBytes, maxPayloadBytes int,
) (uint64, []byte, []byte, bool, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} ||
		maxEntryBytes <= 0 || maxPayloadBytes <= 0 {
		return 0, nil, nil, false, ErrCorrupt
	}
	var index uint64
	var entry, payload []byte
	var found bool
	err := j.readLimit(max(maxEntryBytes, maxPayloadBytes), func(tx database.ReadTransaction) error {
		intents := intentsBucket
		payloads := issuancePayloadBucket
		meta := metaBucket
		entries := entriesBucket
		if tableErr := requireJournalTables(tx, intents, payloads); tableErr != nil {
			return tableErr
		}
		if tableErr := requireJournalTables(tx, meta, entries); tableErr != nil {
			return tableErr
		}
		intent, intentErr := journalRecord(tx, intents, requestID[:])
		if intentErr != nil {
			return intentErr
		}
		storedPayload, payloadErr := journalBoundedRecord(tx, payloads, requestID[:], maxPayloadBytes)
		if payloadErr != nil {
			return payloadErr
		}
		if intent == nil && storedPayload == nil {
			return nil
		}
		if len(intent) != 8+32 || len(storedPayload) == 0 ||
			len(storedPayload) > maxPayloadBytes {
			return ErrCorrupt
		}
		index = binary.BigEndian.Uint64(intent[:8])
		state, err := readState(tx)
		if err != nil || index >= state.Size {
			return errors.Join(err, ErrCorrupt)
		}
		key := indexKey(index)
		storedEntry, entryErr := journalBoundedRecord(tx, entries, key[:], min(maxEntryBytes, journalRecordLimit))
		if entryErr != nil {
			return entryErr
		}
		if len(storedEntry) == 0 || len(storedEntry) > maxEntryBytes {
			return ErrCorrupt
		}
		leaf := merkle.LeafHash(storedEntry)
		if !bytes.Equal(leaf[:], intent[8:]) {
			return ErrCorrupt
		}
		if _, err := merkle.ParseLogEntry(storedEntry); err != nil {
			return ErrCorrupt
		}
		entry = bytes.Clone(storedEntry)
		payload = bytes.Clone(storedPayload)
		found = true
		return nil
	})
	return index, entry, payload, found, err
}
