// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
)

// FencedProtocol validates the durable family binding without creating
// any log, including when a selected future log has no records yet.
func (f *Family) FencedProtocol() (bool, error) {
	if f == nil || f.db == nil {
		return false, ErrCorrupt
	}
	err := f.db.View(context.Background(), familyLimits(), func(tx database.ReadTransaction) error {
		_, err := f.current(tx)
		return err
	})
	return f.fenced, err
}

func (s *Store) familyEffectWrite(action func(database.WriteTransaction) error) error {
	if s == nil || s.family == nil || !s.family.fenced {
		return ErrConflict
	}
	f := s.family
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	return f.db.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
		if _, err := f.current(tx); err != nil {
			return err
		}
		return action(tx)
	})
}

func (s *Store) beginFamilyFenced(claim effect.Claim) (effect.Result, bool, error) {
	var result effect.Result
	var first bool
	err := s.familyEffectWrite(func(tx database.WriteTransaction) error {
		current, err := s.family.current(tx)
		if err != nil {
			return err
		}
		if s.number > current {
			if claim.Kind != ReserveEffectKind || uint32(s.number) != uint32(current)+1 {
				return ErrConflict
			}
			if err := s.family.checkPredecessor(tx, current); err != nil {
				return err
			}
		}
		result, first, err = effect.BeginFamilyTransaction(tx, s.number, claim)
		return err
	})
	return result, first, err
}

func (s *Store) lookupFamilyEffect(id [32]byte) (effect.Result, bool, error) {
	if !s.family.fenced {
		return effect.Result{}, false, ErrConflict
	}
	var result effect.Result
	var found bool
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	err := s.family.db.View(context.Background(), limits, func(tx database.ReadTransaction) error {
		if _, err := s.family.current(tx); err != nil {
			return err
		}
		var err error
		result, found, err = effect.LookupFamilyTransaction(tx, s.number, id)
		return err
	})
	return result, found, err
}
