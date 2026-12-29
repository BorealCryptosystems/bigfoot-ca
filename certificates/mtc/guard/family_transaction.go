// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

func (f *Family) view(number uint16, action func(database.ReadTransaction) error) error {
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	return f.db.View(context.Background(), limits, func(tx database.ReadTransaction) error {
		current, err := f.current(tx)
		if err != nil {
			return err
		}
		return f.scope(tx, nil, number, func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			if number <= current {
				if err := f.checkLog(scoped, number); err != nil {
					return err
				}
			} else if err := f.emptyLog(scoped); err != nil {
				return err
			}
			return action(scoped)
		})
	})
}

func (f *Family) modify(number uint16, reserve bool, action func(database.WriteTransaction) error) error {
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	return f.db.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
		current, err := f.current(tx)
		if err != nil {
			return err
		}
		if number > current {
			if !reserve || uint32(number) != uint32(current)+1 {
				return ErrConflict
			}
			if err := f.checkPredecessor(tx, current); err != nil {
				return err
			}
		}
		return f.scope(tx, tx, number, func(scoped database.ReadTransaction, writable database.WriteTransaction) error {
			if number > current {
				if err := f.initializeLog(writable, number); err != nil {
					return err
				}
				var next [2]byte
				binary.BigEndian.PutUint16(next[:], number)
				if err := writable.Set(familyTable, familyCurrentKey, next[:]); err != nil {
					return err
				}
			} else if err := f.checkLog(scoped, number); err != nil {
				return err
			}
			// Failed reservations roll back both genesis and current number.
			return action(writable)
		})
	})
}

func (f *Family) checkPredecessor(tx database.ReadTransaction, current uint16) error {
	return f.scope(tx, nil, current, func(previous database.ReadTransaction, _ database.WriteTransaction) error {
		if err := f.checkLog(previous, current); err != nil {
			return err
		}
		id, err := guardRecord(previous, metaBucket, latestKey)
		if err != nil {
			return err
		}
		if len(id) != 32 {
			return ErrConflict
		}
		data, err := previous.Get(reservationsBucket, id)
		if err != nil {
			return err
		}
		candidate, confirmed, err := decode(f.origin(current), data)
		if err != nil {
			return err
		}
		if !confirmed || candidate.Size != f.layout.Capacity {
			return ErrConflict
		}
		return nil
	})
}
