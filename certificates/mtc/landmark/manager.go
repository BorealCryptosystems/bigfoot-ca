// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package landmark supervises allocation of published MTC landmarks.
package landmark

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

var ErrManager = errors.New("mtc landmark: manager unavailable")

// Log owns landmark allocation and the single supervised manager binding.
// Its implementation also owns the persistence and fencing of each allocation.
type Log interface {
	FencedCheckpointsReady() bool
	BindLandmarkManager() bool
	AllocateLandmark(time.Time, time.Duration, time.Duration,
		ledger.EntryExpiry) (ledger.Landmark, error)
	AllocateLandmarkFenced(time.Time, time.Duration, time.Duration, uint64,
		ledger.EntryExpiry, effect.Claimer) (ledger.Landmark, bool, error)
}

var _ Log = (*ledger.Journal)(nil)
var _ Log = (*ledger.NoSQLJournal)(nil)

func nilLog(log Log) bool {
	if log == nil {
		return true
	}
	value := reflect.ValueOf(log)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// Manager uses the same durable log as the checkpoint worker but owns only
// landmark transitions. The caller supervises Run and cancels it at shutdown.
type Manager struct {
	journal        Log
	cadence        time.Duration
	maxLifetime    time.Duration
	effects        effect.Claimer
	maxScanEntries uint64
	running        atomic.Bool
}

func New(journal Log, cadence,
	maxLifetime time.Duration,
) (*Manager, error) {
	if nilLog(journal) || journal.FencedCheckpointsReady() ||
		cadence < time.Second || maxLifetime < time.Second ||
		!journal.BindLandmarkManager() {
		return nil, ErrManager
	}
	return &Manager{journal: journal, cadence: cadence,
		maxLifetime: maxLifetime}, nil
}

// NewFenced supervises landmarks for a SQL-owned MTC journal. The caller
// supplies the active pinned-lease claimer and an explicit expiry-scan bound.
func NewFenced(journal Log, effects effect.Claimer,
	cadence, maxLifetime time.Duration, maxScanEntries uint64,
) (*Manager, error) {
	if nilLog(journal) || !journal.FencedCheckpointsReady() ||
		effects == nil || effects.Generation() == 0 ||
		cadence < time.Second || maxLifetime < time.Second ||
		maxScanEntries == 0 || !journal.BindLandmarkManager() {
		return nil, ErrManager
	}
	return &Manager{
		journal: journal, effects: effects, cadence: cadence,
		maxLifetime: maxLifetime, maxScanEntries: maxScanEntries,
	}, nil
}

// Step attempts one durable allocation after a cosigned checkpoint. The
// absence of new published entries or an unelapsed cadence is not a failure.
func (m *Manager) Step(now time.Time) (bool, error) {
	if m == nil || now.IsZero() {
		return false, ErrManager
	}
	var allocated bool
	var err error
	if m.effects != nil {
		_, allocated, err = m.journal.AllocateLandmarkFenced(now,
			m.cadence, m.maxLifetime, m.maxScanEntries,
			certificate.EntryExpiry, m.effects)
	} else {
		_, err = m.journal.AllocateLandmark(now, m.cadence,
			m.maxLifetime, certificate.EntryExpiry)
		allocated = err == nil
	}
	if errors.Is(err, ledger.ErrLandmarkPending) {
		return false, nil
	}
	return allocated, err
}

// Run performs an immediate step then polls on the configured interval.
// It starts no detached work. Repeated failures return to the supervisor.
func (m *Manager) Run(ctx context.Context, pollInterval time.Duration,
	maxRetries int,
) error {
	if m == nil || ctx == nil || pollInterval < time.Second ||
		maxRetries < 0 || !m.running.CompareAndSwap(false, true) {
		return ErrManager
	}
	defer m.running.Store(false)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := m.Step(time.Now())
		if err != nil {
			failures++
			if failures > maxRetries {
				return fmt.Errorf("mtc landmark blocked after %d failures: %w",
					failures, err)
			}
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
