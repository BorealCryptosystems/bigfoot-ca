// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package landmark supervises allocation of published MTC landmarks.
package landmark

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

var ErrManager = errors.New("mtc landmark: manager unavailable")

// Manager uses the same durable log as the checkpoint worker but owns only
// landmark transitions. The caller supervises Run and cancels it at shutdown.
type Manager struct {
	journal     *ledger.Journal
	cadence     time.Duration
	maxLifetime time.Duration
	running     atomic.Bool
}

func New(journal *ledger.Journal, cadence,
	maxLifetime time.Duration,
) (*Manager, error) {
	if journal == nil || cadence < time.Second || maxLifetime < time.Second ||
		!journal.BindLandmarkManager() {
		return nil, ErrManager
	}
	return &Manager{journal: journal, cadence: cadence,
		maxLifetime: maxLifetime}, nil
}

// Step attempts one durable allocation after a cosigned checkpoint. The
// absence of new published entries or an unelapsed cadence is not a failure.
func (m *Manager) Step(now time.Time) (bool, error) {
	if m == nil || now.IsZero() {
		return false, ErrManager
	}
	_, err := m.journal.AllocateLandmark(now, m.cadence,
		m.maxLifetime, certificate.EntryExpiry)
	if errors.Is(err, ledger.ErrLandmarkPending) {
		return false, nil
	}
	return err == nil, err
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
