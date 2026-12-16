// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"time"
)

// MaxPoPAccountOrders is half the deactivation batch exercised on bbolt and
// both Badger versions. The stored-order byte budget also limits that batch.
const MaxPoPAccountOrders = 128

// MaxPoPActiveOrders is the largest global slot range qualified for the
// current single-CA local storage deployment.
const MaxPoPActiveOrders = 256

// MaxPoPSQLConflictRetries bounds complete application-level retries on top
// of the SQL driver's own bounded transaction retries.
const MaxPoPSQLConflictRetries = 16

// PoPOrderWriteBudgetBytes bounds the aggregate serialized order records in
// an account deactivation. A batch twice this size was exercised on all
// qualified stores; the drivers' transaction limits are tested separately.
const PoPOrderWriteBudgetBytes = 4 << 20

// ACMEPoPConfig explicitly enables the experimental ML-KEM PoP-01 path.
// Bounds are operator choices; no unmeasured capacity is silently selected.
type ACMEPoPConfig struct {
	MaxActiveOrders      int `json:"maxActiveOrders"`
	MaxActivePerAccount  int `json:"maxActivePerAccount"`
	MaxStoredOrderBytes  int `json:"maxStoredOrderBytes"`
	SQLConflictRetries   int `json:"sqlConflictRetries,omitempty"`
	SweepBatchSize       int `json:"sweepBatchSize"`
	SweepIntervalSeconds int `json:"sweepIntervalSeconds"`
}

func (p *ACMEPoPConfig) Validate() error {
	if p == nil {
		return nil
	}
	if p.MaxActiveOrders <= 0 || p.MaxActiveOrders > MaxPoPActiveOrders ||
		p.MaxActivePerAccount <= 0 ||
		p.MaxActivePerAccount > p.MaxActiveOrders ||
		p.MaxActivePerAccount > MaxPoPAccountOrders ||
		p.MaxStoredOrderBytes <= 0 ||
		p.SQLConflictRetries < 0 ||
		p.SQLConflictRetries > MaxPoPSQLConflictRetries ||
		p.MaxActivePerAccount > PoPOrderWriteBudgetBytes/p.MaxStoredOrderBytes ||
		p.SweepBatchSize <= 0 || p.SweepBatchSize > p.MaxActiveOrders ||
		p.SweepIntervalSeconds <= 0 ||
		int64(p.SweepIntervalSeconds) > (1<<63-1)/int64(time.Second) {
		return errors.New("acmePoP capacities, batch size, and interval must be positive and bounded")
	}
	return nil
}
