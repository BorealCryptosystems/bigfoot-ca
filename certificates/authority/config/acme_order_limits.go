// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"time"
)

// DefaultACMEOrderCleanupIntervalSeconds schedules bounded maintenance once
// per hour when an administrator does not configure another cadence. This is
// not a throughput guarantee or a capacity ceiling.
const DefaultACMEOrderCleanupIntervalSeconds int64 = 3600
const DefaultACMEOrderListConcurrency = 16

// ACMEOrderLimitsConfig bounds per-account ACME order and finalization state.
// MaxStoredBytesPerAccount counts serialized order records and the reserved
// maximum of finalization proofs, separately for ordinary and PoP orders.
// It does not count certificates, CA registers, replay ledgers, SQL pages or
// WAL. A zero ceiling disables that ceiling for private deployments. Durations
// use seconds; zero retention duration selects the documented 30-day default.
// Zero cleanupIntervalSeconds selects hourly maintenance. Public services must
// configure effective capacity and creation-rate ceilings before exposure.
// maxConcurrentLists limits simultaneous order-list reads in each CA process;
// zero selects 16. It is not a global SQL concurrency limit.
type ACMEOrderLimitsConfig struct {
	MaxActivePerAccount        uint64 `json:"maxActivePerAccount,omitempty"`
	MaxStoredBytesPerAccount   uint64 `json:"maxStoredBytesPerAccount,omitempty"`
	MaxNewPerAccountWindow     uint64 `json:"maxNewPerAccountWindow,omitempty"`
	MaxNewPerProvisionerWindow uint64 `json:"maxNewPerProvisionerWindow,omitempty"`
	NewOrderWindowSeconds      int64  `json:"newOrderWindowSeconds,omitempty"`
	InvalidRetentionSeconds    int64  `json:"invalidRetentionSeconds,omitempty"`
	ValidMinRetentionSeconds   int64  `json:"validMinRetentionSeconds,omitempty"`
	CleanupIntervalSeconds     int64  `json:"cleanupIntervalSeconds,omitempty"`
	MaxConcurrentLists         int    `json:"maxConcurrentLists,omitempty"`
}

// EffectiveACMEOrderLimits returns the value actually used by startup,
// migration and reload comparison. It does not mutate the input configuration.
func EffectiveACMEOrderLimits(limits *ACMEOrderLimitsConfig) ACMEOrderLimitsConfig {
	var effective ACMEOrderLimitsConfig
	if limits != nil {
		effective = *limits
	}
	if effective.CleanupIntervalSeconds == 0 {
		effective.CleanupIntervalSeconds = DefaultACMEOrderCleanupIntervalSeconds
	}
	if effective.MaxConcurrentLists == 0 {
		effective.MaxConcurrentLists = DefaultACMEOrderListConcurrency
	}
	return effective
}

func (limits *ACMEOrderLimitsConfig) Validate() error {
	if limits == nil {
		return nil
	}
	const maxSeconds = int64(^uint64(0)>>1) / int64(time.Second)
	if limits.NewOrderWindowSeconds < 0 ||
		limits.InvalidRetentionSeconds < 0 ||
		limits.ValidMinRetentionSeconds < 0 ||
		limits.CleanupIntervalSeconds < 0 ||
		limits.NewOrderWindowSeconds > maxSeconds ||
		limits.InvalidRetentionSeconds > maxSeconds ||
		limits.ValidMinRetentionSeconds > maxSeconds ||
		limits.CleanupIntervalSeconds > maxSeconds ||
		limits.MaxConcurrentLists < 0 || limits.MaxConcurrentLists > 1024 ||
		(limits.MaxNewPerAccountWindow != 0 ||
			limits.MaxNewPerProvisionerWindow != 0) &&
			limits.NewOrderWindowSeconds == 0 ||
		limits.ValidMinRetentionSeconds != 0 &&
			limits.ValidMinRetentionSeconds < int64(30*24*time.Hour/time.Second) {
		return errors.New("invalid ACME order quota or retention configuration")
	}
	return nil
}
