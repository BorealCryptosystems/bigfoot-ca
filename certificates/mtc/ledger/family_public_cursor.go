// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"
)

var familyPublicThroughKey = []byte("public-through-v1")

// PublicPromotionThrough returns the last closed journal whose entire prefix
// was promoted. It is scheduling metadata, never evidence of validation.
// A service processes only the next closed journal per promotion pass.
func (f *NoSQLFamily) PublicPromotionThrough(ctx context.Context) (uint16, error) {
	state, _, err := f.read(ctx)
	if err != nil {
		return 0, err
	}
	wire, err := f.reader.GetBoundedContext(ctx, noSQLFamilyTable, familyPublicThroughKey, 2)
	if database.IsErrNotFound(err) {
		return 0, nil
	}
	if err != nil || len(wire) != 2 {
		return 0, errors.Join(ErrCorrupt, err)
	}
	number := binary.BigEndian.Uint16(wire)
	if number == 0 || number >= state.current {
		return 0, ErrCorrupt
	}
	return number, nil
}

// AdvanceFamilyPublicPromotion records this completed closed journal. A
// stale supervisor, skipped number or absent publication is refused. Records
// remain per journal; advancing the cursor does not delete historical data.
func (j *NoSQLJournal) AdvanceFamilyPublicPromotion(ctx context.Context, previous uint16) error {
	if j == nil || j.family == nil {
		return ErrCorrupt
	}
	f, next := j.family, j.familyNumber
	state, raw, err := f.read(ctx)
	if err != nil {
		return err
	}
	if next == 0 || uint32(next) != uint32(previous)+1 || next >= state.current {
		return ErrConflict
	}
	record, _, err := j.LocalPublicRecord(ctx)
	if err != nil || record.CheckedSize != f.config.Capacity || len(record.Note) == 0 {
		return errors.Join(ErrConflict, err)
	}
	var old []byte
	if previous != 0 {
		old = make([]byte, 2)
		binary.BigEndian.PutUint16(old, previous)
	}
	wire := make([]byte, 2)
	binary.BigEndian.PutUint16(wire, next)
	tx := new(database.Tx)
	tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, raw)
	tx.Cmp(noSQLFamilyTable, familyPublicThroughKey, old)
	tx.Set(noSQLFamilyTable, familyPublicThroughKey, wire)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.store.Update(tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(ErrUncertain, err)
	}
	return nil
}
