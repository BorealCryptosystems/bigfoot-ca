// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"

	"go.etcd.io/bbolt"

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
	err := j.db.View(func(tx *bbolt.Tx) error {
		intents := tx.Bucket(intentsBucket)
		payloads := tx.Bucket(issuancePayloadBucket)
		meta := tx.Bucket(metaBucket)
		entries := tx.Bucket(entriesBucket)
		if intents == nil || payloads == nil || meta == nil || entries == nil {
			return ErrCorrupt
		}
		intent := intents.Get(requestID[:])
		storedPayload := payloads.Get(requestID[:])
		if intent == nil && storedPayload == nil {
			return nil
		}
		if len(intent) != 8+32 || len(storedPayload) == 0 ||
			len(storedPayload) > maxPayloadBytes {
			return ErrCorrupt
		}
		index = binary.BigEndian.Uint64(intent[:8])
		state, err := readState(meta)
		if err != nil || index >= state.Size {
			return ErrCorrupt
		}
		key := indexKey(index)
		storedEntry := entries.Get(key[:])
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
