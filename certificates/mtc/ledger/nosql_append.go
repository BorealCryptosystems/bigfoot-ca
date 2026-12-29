// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrUncertain = errors.New("mtc ledger: append outcome is uncertain")

const maxLocalAppendAttempts = 16

func noSQLKey(prefix byte, suffix []byte) []byte {
	key := make([]byte, 1+len(suffix))
	key[0] = prefix
	copy(key[1:], suffix)
	return key
}

func noSQLIndexKey(prefix byte, index uint64) []byte {
	var suffix [8]byte
	binary.BigEndian.PutUint64(suffix[:], index)
	return noSQLKey(prefix, suffix[:])
}

func (j *NoSQLJournal) readValue(key []byte, limit int) ([]byte, bool, error) {
	if j == nil || j.db == nil || len(key) == 0 || limit <= 0 {
		return nil, false, ErrCorrupt
	}
	value, err := j.db.GetBounded(noSQLJournalTable, key, limit)
	if database.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil || value == nil {
		return nil, false, errors.Join(err, ErrCorrupt)
	}
	return value, true, nil
}

// LookupIssuance reads the exact immutable append tuple. A missing component
// of an otherwise present tuple is corruption, never an absent request.
func (j *NoSQLJournal) LookupIssuance(requestID [32]byte,
	maxEntryBytes, maxPayloadBytes int,
) (uint64, []byte, []byte, bool, error) {
	if j == nil || requestID == [32]byte{} || maxEntryBytes <= 0 ||
		maxPayloadBytes <= 0 || maxEntryBytes > j.maxEntryBytes ||
		maxPayloadBytes > j.maxPayloadBytes {
		return 0, nil, nil, false, ErrCorrupt
	}
	intent, hasIntent, err := j.readValue(noSQLKey('i', requestID[:]), 40)
	if err != nil {
		return 0, nil, nil, false, err
	}
	payload, hasPayload, err := j.readValue(noSQLKey('p', requestID[:]),
		maxPayloadBytes)
	if err != nil {
		return 0, nil, nil, false, err
	}
	if !hasIntent && !hasPayload {
		return 0, nil, nil, false, nil
	}
	if !hasIntent && hasPayload {
		// The immutable tuple is written atomically, but the bounded reads
		// are separate snapshots. An append may commit between them. Read
		// the intent once more after observing the payload; a still missing
		// intent is corruption. This never repeats or repairs an append.
		intent, hasIntent, err = j.readValue(noSQLKey('i', requestID[:]), 40)
		if err != nil {
			return 0, nil, nil, false, err
		}
	}
	if !hasIntent || !hasPayload || len(intent) != 40 || len(payload) == 0 {
		return 0, nil, nil, false, ErrCorrupt
	}
	index := binary.BigEndian.Uint64(intent[:8])
	state, _, err := j.readState()
	if err != nil || index >= state.Size {
		return 0, nil, nil, false, ErrCorrupt
	}
	entry, found, err := j.readValue(noSQLIndexKey('e', index),
		maxEntryBytes)
	if err != nil || !found || len(entry) == 0 {
		return 0, nil, nil, false, errors.Join(err, ErrCorrupt)
	}
	leaf := merkle.LeafHash(entry)
	if !bytes.Equal(leaf[:], intent[8:]) {
		return 0, nil, nil, false, ErrCorrupt
	}
	storedLeaf, err := j.nodeReader()(0, index)
	if err != nil || storedLeaf != leaf {
		return 0, nil, nil, false, ErrCorrupt
	}
	if _, err := merkle.ParseLogEntry(entry); err != nil {
		return 0, nil, nil, false, ErrCorrupt
	}
	return index, entry, payload, true, nil
}

// AppendFencedIssuance applies a previously reserved one-shot SQL claim.
// Its journal mutation is a single nosql.Update on the authority database.
// An uncertain COMMIT is reconciled from the exact durable tuple; absence
// after an uncertain result never authorizes another append attempt.
func (j *NoSQLJournal) AppendFencedIssuance(effects effect.Claimer,
	claim effect.Claim, requestID [32]byte, index uint64,
	entry, payload []byte,
) (uint64, error) {
	if j == nil || j.db == nil || !j.fenced || nilNoSQLDependency(effects) ||
		effects.Generation() == 0 || claim.Generation != effects.Generation() ||
		requestID == [32]byte{} || len(entry) == 0 ||
		len(entry) > j.maxEntryBytes || len(payload) == 0 ||
		len(payload) > j.maxPayloadBytes {
		return 0, ErrConflict
	}
	expected, err := AppendEffectClaim(effects.Generation(),
		requestID, index, entry, payload)
	if err != nil || claim != expected {
		return 0, ErrConflict
	}
	_, complete, err := effects.Result(claim)
	if err != nil || complete {
		return 0, errors.Join(err, ErrConflict)
	}
	if _, err := merkle.ParseLogEntry(entry); err != nil {
		return 0, ErrConflict
	}
	return j.appendExactIssuance(requestID, index, entry, payload)
}

// appendExactIssuance commits one immutable issuance tuple and the resulting
// tree head in a single conditional update. A failed update is reconciled by
// reading the exact tuple before its outcome is classified.
func (j *NoSQLJournal) appendExactIssuance(requestID [32]byte,
	index uint64, entry, payload []byte,
) (uint64, error) {
	priorIndex, priorEntry, priorPayload, found, err := j.LookupIssuance(
		requestID, j.maxEntryBytes, j.maxPayloadBytes)
	if err != nil {
		return 0, err
	}
	if found {
		if priorIndex != index || !bytes.Equal(priorEntry, entry) ||
			!bytes.Equal(priorPayload, payload) {
			return 0, ErrConflict
		}
		return index, nil
	}
	state, frontier, err := j.readState()
	if err != nil {
		return 0, err
	}
	if index != state.Size || state.Size >= j.maxEntries {
		return 0, ErrConflict
	}
	previous := encodeNoSQLState(state, frontier)
	nextFrontier := bytes.Clone(frontier)
	nextRoot, nodes := addToFrontier(state.Size, nextFrontier, entry)
	next := encodeNoSQLState(checkpoint.State{
		Origin: j.origin, Size: state.Size + 1, Root: nextRoot,
	}, nextFrontier)
	entryKey := noSQLIndexKey('e', index)
	intentKey := noSQLKey('i', requestID[:])
	payloadKey := noSQLKey('p', requestID[:])
	var intent [40]byte
	binary.BigEndian.PutUint64(intent[:8], index)
	leaf := merkle.LeafHash(entry)
	copy(intent[8:], leaf[:])
	tx := new(database.Tx)
	if err := j.compareFamilyCurrent(tx); err != nil {
		return 0, err
	}
	tx.Cmp(noSQLJournalTable, noSQLStateKey, previous)
	for _, key := range [][]byte{entryKey, intentKey, payloadKey} {
		tx.Cmp(noSQLJournalTable, key, nil)
	}
	for _, node := range nodes {
		key := nodeKey(node.level, node.index)
		tx.Cmp(noSQLJournalTable, noSQLKey('n', key[:]), nil)
	}
	tx.Set(noSQLJournalTable, noSQLStateKey, next)
	tx.Set(noSQLJournalTable, entryKey, bytes.Clone(entry))
	tx.Set(noSQLJournalTable, intentKey, intent[:])
	tx.Set(noSQLJournalTable, payloadKey, bytes.Clone(payload))
	for _, node := range nodes {
		key := nodeKey(node.level, node.index)
		tx.Set(noSQLJournalTable, noSQLKey('n', key[:]), node.hash[:])
	}
	j.publicationMu.RLock()
	err = j.db.Update(tx)
	j.publicationMu.RUnlock()
	if err != nil {
		priorIndex, priorEntry, priorPayload, found, readErr :=
			j.LookupIssuance(requestID, j.maxEntryBytes,
				j.maxPayloadBytes)
		if readErr == nil && found && priorIndex == index &&
			bytes.Equal(priorEntry, entry) && bytes.Equal(priorPayload, payload) {
			return index, nil
		}
		if errors.Is(err, database.ErrTransactionConflict) {
			// nosql guarantees this snapshot committed no writes. Preserve
			// its diagnostic without granting an automatic append retry.
			return 0, errors.Join(err, readErr)
		}
		if errors.Is(err, database.ErrCompareFailed) && readErr == nil {
			return 0, ErrConflict
		}
		return 0, errors.Join(ErrUncertain, err, readErr)
	}
	return index, nil
}

// AppendAuthorizedIssuance is the local, unfenced path. The caller binds the
// request ID to its authority and authorization before entering this method.
// A concurrent append can change the next index; the deterministic builder is
// then invoked again at the new index, up to maxLocalAppendAttempts.
func (j *NoSQLJournal) AppendAuthorizedIssuance(requestID [32]byte,
	build func(uint64) ([]byte, []byte, error),
	validateRetry func(uint64, []byte) error,
) (uint64, error) {
	if j == nil || j.db == nil || j.fenced ||
		requestID == [32]byte{} || build == nil || validateRetry == nil {
		return 0, checkpoint.ErrInvalid
	}
	for attempt := 0; attempt < maxLocalAppendAttempts; attempt++ {
		priorIndex, _, priorPayload, found, err := j.LookupIssuance(
			requestID, j.maxEntryBytes, j.maxPayloadBytes)
		if err != nil {
			return 0, err
		}
		if found {
			if err := validateRetry(priorIndex, priorPayload); err != nil {
				return 0, err
			}
			return priorIndex, nil
		}
		if err := j.compareFamilyCurrent(nil); err != nil {
			return 0, err
		}
		state, _, err := j.readState()
		if err != nil {
			return 0, err
		}
		if state.Size >= j.maxEntries {
			return 0, ErrLimit
		}
		entry, payload, err := build(state.Size)
		if err != nil {
			return 0, err
		}
		if len(entry) == 0 || len(entry) > j.maxEntryBytes ||
			len(payload) == 0 || len(payload) > j.maxPayloadBytes {
			return 0, ErrLimit
		}
		if _, err := merkle.ParseLogEntry(entry); err != nil {
			return 0, err
		}
		index, err := j.appendExactIssuance(requestID, state.Size,
			entry, payload)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return index, err
	}
	return 0, ErrConflict
}
