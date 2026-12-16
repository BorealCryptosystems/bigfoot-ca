// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestACMEPoPPerAccountLimit(t *testing.T) {
	policy := &ACMEPoPConfig{
		MaxActiveOrders: 256, MaxActivePerAccount: MaxPoPAccountOrders,
		MaxStoredOrderBytes: 32 << 10,
		SweepBatchSize:      16, SweepIntervalSeconds: 30,
	}
	if err := policy.Validate(); err != nil {
		t.Fatalf("qualified per-account limit rejected: %v", err)
	}
	policy.MaxActivePerAccount++
	if err := policy.Validate(); err == nil {
		t.Fatal("unqualified deactivation batch admitted")
	}
	policy.MaxActivePerAccount = MaxPoPAccountOrders
	policy.MaxStoredOrderBytes++
	if err := policy.Validate(); err == nil {
		t.Fatal("unqualified deactivation byte budget admitted")
	}
	policy.MaxStoredOrderBytes = 1 << 20
	policy.MaxActivePerAccount = 4
	if err := policy.Validate(); err != nil {
		t.Fatalf("larger order with lower account capacity rejected: %v", err)
	}
	policy.MaxActiveOrders = MaxPoPActiveOrders + 1
	if err := policy.Validate(); err == nil {
		t.Fatal("global active order limit was not enforced")
	}
}

func TestACMEPoPSQLConflictRetryBudget(t *testing.T) {
	policy := &ACMEPoPConfig{
		MaxActiveOrders:      2,
		MaxActivePerAccount:  1,
		MaxStoredOrderBytes:  4096,
		SQLConflictRetries:   2,
		SweepBatchSize:       1,
		SweepIntervalSeconds: 1,
	}
	if err := policy.Validate(); err != nil {
		t.Fatalf("positive SQL conflict retry budget rejected: %v", err)
	}
	policy.SQLConflictRetries = -1
	if err := policy.Validate(); err == nil {
		t.Fatal("negative SQL conflict retry budget accepted")
	}
	policy.SQLConflictRetries = MaxPoPSQLConflictRetries + 1
	if err := policy.Validate(); err == nil {
		t.Fatal("unbounded SQL conflict retry budget accepted")
	}
}
