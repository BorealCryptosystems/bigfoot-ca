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
	family  *ledger.NoSQLFamily
	options ledger.FamilyLandmarkOptions
}

// NewFamily uses the existing supervised loop for the whole authority family.
// It creates no worker per journal and does not start background work.
func NewFamily(family *ledger.NoSQLFamily, options ledger.FamilyLandmarkOptions) (*Manager, error) {
	if family == nil || options.Validate() != nil {
		return nil, ErrManager
	}
	return New(&familyLog{family: family, options: options}, options.Cadence, options.MaxLifetime)
}

func (f *familyLog) BindLandmarkManager() bool  { return f.family.BindLandmarkManager() }
func (*familyLog) FencedCheckpointsReady() bool { return false }

func (f *familyLog) AllocateLandmark(now time.Time, cadence, maxLifetime time.Duration, expiry ledger.EntryExpiry) (ledger.Landmark, error) {
	if cadence != f.options.Cadence || maxLifetime != f.options.MaxLifetime {
		return ledger.Landmark{}, ErrManager
	}
	result, err := f.family.AllocateLandmark(context.Background(), now, f.options, expiry)
	return result.Landmark, err
}

func (*familyLog) AllocateLandmarkFenced(time.Time, time.Duration, time.Duration, uint64, ledger.EntryExpiry, effect.Claimer) (ledger.Landmark, bool, error) {
	return ledger.Landmark{}, false, ErrManager
}
