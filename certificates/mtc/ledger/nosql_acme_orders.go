// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"
)

func encodeNoSQLACMERef(ref ACMEOrderRef) ([]byte, error) {
	if !ref.valid() {
		return nil, ErrCorrupt
	}
	wire, err := json.Marshal(ref)
	if err != nil || len(wire) == 0 || len(wire) > maxACMEOrderRefBytes {
		return nil, errors.Join(err, ErrLimit)
	}
	return wire, nil
}

func decodeNoSQLACMERef(requestID [32]byte, wire []byte) (ACMEOrderRef, error) {
	if len(wire) == 0 || len(wire) > maxACMEOrderRefBytes {
		return ACMEOrderRef{}, ErrCorrupt
	}
	var ref ACMEOrderRef
	if err := json.Unmarshal(wire, &ref); err != nil ||
		!ref.valid() || ref.RequestID != requestID {
		return ACMEOrderRef{}, ErrCorrupt
	}
	canonical, err := json.Marshal(ref)
	if err != nil || !bytes.Equal(canonical, wire) {
		return ACMEOrderRef{}, ErrCorrupt
	}
	return ref, nil
}

func (j *NoSQLJournal) readACMEValue(key []byte, limit int) (
	[]byte, bool, error,
) {
	if j == nil || j.db == nil || len(key) == 0 || limit <= 0 {
		return nil, false, ErrCorrupt
	}
	wire, err := j.db.GetBounded(noSQLACMEOrderTable, key, limit)
	if database.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil || wire == nil {
		return nil, false, errors.Join(err, ErrCorrupt)
	}
	return wire, true, nil
}

func (j *NoSQLJournal) acmeCount() (uint64, []byte, error) {
	wire, found, err := j.readACMEValue(noSQLACMECountKey, 8)
	if err != nil || !found || len(wire) != 8 {
		return 0, nil, errors.Join(err, ErrCorrupt)
	}
	return binary.BigEndian.Uint64(wire), wire, nil
}

// BindACMEOrder stores a bounded locator. The ACME database alone decides
// whether its account and order remain authorized. A family journal binds a
// new locator only while current, committing its immutable family index in
// the same transaction. Existing identical bindings remain readable after
// rotation; no uncertain family write is retried or converted to success.
func (j *NoSQLJournal) BindACMEOrder(ref ACMEOrderRef,
	maxOutstanding int,
) error {
	if j == nil || j.db == nil || maxOutstanding <= 0 ||
		ref.Origin != "" && ref.Origin != j.origin || j.family != nil && ref.Origin == "" {
		return ErrCorrupt
	}
	wire, err := encodeNoSQLACMERef(ref)
	if err != nil {
		return err
	}
	prior, found, err := j.ACMEOrderByRequestID(ref.RequestID)
	if err != nil {
		return err
	}
	if found {
		if prior == ref {
			if j.family != nil {
				return j.checkFamilyACMERef(ref, wire)
			}
			return nil
		}
		return ErrConflict
	}
	count, countWire, err := j.acmeCount()
	if err != nil {
		return err
	}
	if count >= uint64(maxOutstanding) {
		return ErrLimit
	}
	var next [8]byte
	binary.BigEndian.PutUint64(next[:], count+1)
	tx := new(database.Tx)
	tx.Cmp(noSQLACMEOrderTable, noSQLACMECountKey, countWire)
	tx.Cmp(noSQLACMEOrderTable, noSQLKey('a', ref.RequestID[:]), nil)
	tx.Set(noSQLACMEOrderTable, noSQLACMECountKey, next[:])
	tx.Set(noSQLACMEOrderTable, noSQLKey('a', ref.RequestID[:]), wire)
	if j.family != nil {
		if err := j.addFamilyACMEBinding(tx, ref, wire); err != nil {
			return err
		}
		updater, ok := j.db.(database.ContextUpdater)
		if !ok {
			return database.ErrOpNotSupported
		}
		if err := updater.UpdateContext(context.Background(), tx); err != nil {
			if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
				return err
			}
			return errors.Join(ErrUncertain, err)
		}
		return nil
	}
	if err := j.db.Update(tx); err != nil {
		prior, found, readErr := j.ACMEOrderByRequestID(ref.RequestID)
		if readErr == nil && found && prior == ref {
			return nil
		}
		if readErr == nil && found ||
			readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return ErrConflict
		}
		return errors.Join(ErrUncertain, err, readErr)
	}
	return nil
}

// ACMEOrderByRequestID performs one bounded point lookup of a locator.
func (j *NoSQLJournal) ACMEOrderByRequestID(requestID [32]byte) (
	ACMEOrderRef, bool, error,
) {
	if j == nil || j.db == nil || requestID == [32]byte{} {
		return ACMEOrderRef{}, false, ErrCorrupt
	}
	wire, found, err := j.readACMEValue(noSQLKey('a', requestID[:]),
		maxACMEOrderRefBytes)
	if err != nil || !found {
		return ACMEOrderRef{}, false, err
	}
	ref, err := decodeNoSQLACMERef(requestID, wire)
	if err == nil && (ref.Origin != "" && ref.Origin != j.origin || j.family != nil && ref.Origin == "") {
		return ACMEOrderRef{}, false, ErrCorrupt
	}
	return ref, err == nil, err
}

// ACMEOrdersAfter pages by request ID without reading entries or payloads.
// A call returns at most the driver's bounded page capacity even if the
// requested limit is larger.
func (j *NoSQLJournal) ACMEOrdersAfter(after [32]byte,
	limit int,
) ([]ACMEOrderRef, error) {
	if j == nil || j.db == nil || limit <= 0 {
		return nil, ErrCorrupt
	}
	if limit > database.MaxListPageEntries {
		limit = database.MaxListPageEntries
	}
	cursor := []byte{'a'}
	if after != [32]byte{} {
		cursor = noSQLKey('a', after[:])
	}
	rows, err := j.db.ListPage(noSQLACMEOrderTable, cursor,
		limit, maxACMEOrderRefBytes)
	if err != nil {
		return nil, err
	}
	refs := make([]ACMEOrderRef, 0, len(rows))
	for _, row := range rows {
		if row == nil || len(row.Key) == 0 {
			return nil, ErrCorrupt
		}
		if row.Key[0] != 'a' {
			break
		}
		if len(row.Key) != 33 {
			return nil, ErrCorrupt
		}
		var requestID [32]byte
		copy(requestID[:], row.Key[1:])
		ref, err := decodeNoSQLACMERef(requestID, row.Value)
		if err != nil {
			return nil, err
		}
		if ref.Origin != "" && ref.Origin != j.origin || j.family != nil && ref.Origin == "" {
			return nil, ErrCorrupt
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// ACMEOrderSubmitted requires both the immutable intent and its payload.
func (j *NoSQLJournal) ACMEOrderSubmitted(requestID [32]byte) (bool, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} {
		return false, ErrCorrupt
	}
	_, _, _, found, err := j.LookupIssuance(requestID,
		j.maxEntryBytes, j.maxPayloadBytes)
	return found, err
}

// ForgetACMEOrder removes only the exact binding and decrements its quota
// counter in the same fenced authority transaction.
func (j *NoSQLJournal) ForgetACMEOrder(ref ACMEOrderRef) error {
	if j == nil || j.db == nil || !ref.valid() {
		return ErrCorrupt
	}
	prior, found, err := j.ACMEOrderByRequestID(ref.RequestID)
	if err != nil || !found {
		return err
	}
	if prior != ref {
		return ErrConflict
	}
	count, countWire, err := j.acmeCount()
	if err != nil || count == 0 {
		return errors.Join(err, ErrCorrupt)
	}
	wire, err := encodeNoSQLACMERef(ref)
	if err != nil {
		return err
	}
	var next [8]byte
	binary.BigEndian.PutUint64(next[:], count-1)
	tx := new(database.Tx)
	tx.Cmp(noSQLACMEOrderTable, noSQLACMECountKey, countWire)
	tx.Cmp(noSQLACMEOrderTable, noSQLKey('a', ref.RequestID[:]), wire)
	tx.Set(noSQLACMEOrderTable, noSQLACMECountKey, next[:])
	tx.Del(noSQLACMEOrderTable, noSQLKey('a', ref.RequestID[:]))
	if err := j.db.Update(tx); err != nil {
		_, found, readErr := j.ACMEOrderByRequestID(ref.RequestID)
		if readErr == nil && !found {
			return nil
		}
		if readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return ErrConflict
		}
		return errors.Join(ErrUncertain, err, readErr)
	}
	return nil
}
