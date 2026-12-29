// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package landmark

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

type familyLog struct {
	selectEffects func(uint16) (effect.Claimer, error)
	family        *ledger.NoSQLFamily
	options       ledger.FamilyLandmarkOptions
}

// NewFamily uses the existing supervised loop for the whole authority family.
// It creates no worker per journal and does not start background work.
func NewFamily(family *ledger.NoSQLFamily, options ledger.FamilyLandmarkOptions) (*Manager, error) {
	if family == nil || options.Validate() != nil {
		return nil, ErrManager
	}
	return New(&familyLog{family: family, options: options}, options.Cadence, options.MaxLifetime)
}

func (f *familyLog) BindLandmarkManager() bool    { return f.family.BindLandmarkManager() }
func (f *familyLog) FencedCheckpointsReady() bool { return f.selectEffects != nil }

func (f *familyLog) AllocateLandmark(now time.Time, cadence, maxLifetime time.Duration, expiry ledger.EntryExpiry) (ledger.Landmark, error) {
	if cadence != f.options.Cadence || maxLifetime != f.options.MaxLifetime {
		return ledger.Landmark{}, ErrManager
	}
	result, err := f.family.AllocateLandmark(context.Background(), now, f.options, expiry)
	return result.Landmark, err
}

func (f *familyLog) AllocateLandmarkFenced(now time.Time, cadence, lifetime time.Duration, maxEntries uint64, expiry ledger.EntryExpiry, owner effect.Claimer) (ledger.Landmark, bool, error) {
	if f.selectEffects == nil || cadence != f.options.Cadence || lifetime != f.options.MaxLifetime || maxEntries != f.options.MaxScanEntries || owner == nil || owner.Generation() == 0 {
		return ledger.Landmark{}, false, ErrManager
	}
	selectCurrent := func(number uint16) (effect.Claimer, error) {
		selected, err := f.selectEffects(number)
		if err != nil {
			return nil, err
		}
		if selected == nil || selected.Generation() != owner.Generation() {
			return nil, ErrManager
		}
		return selected, nil
	}
	result, err := f.family.AllocateLandmarkFenced(context.Background(), now, f.options, expiry, selectCurrent)
	return result.Landmark, err == nil, err
}

// NewFencedFamily uses one existing supervised allocator for the entire family.
// The selector supplies the current owner's claimer for an exact journal; it
// creates no lease, timer or process and cannot select a different physical DB.
func NewFencedFamily(family *ledger.NoSQLFamily, options ledger.FamilyLandmarkOptions,
	owner effect.Claimer, selectEffects func(uint16) (effect.Claimer, error),
) (*Manager, error) {
	if family == nil || options.Validate() != nil || selectEffects == nil {
		return nil, ErrManager
	}
	return NewFenced(&familyLog{family: family, options: options, selectEffects: selectEffects}, owner,
		options.Cadence, options.MaxLifetime, options.MaxScanEntries)
}
