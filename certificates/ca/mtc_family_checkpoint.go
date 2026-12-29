// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

// mtcFamilyCheckpoint supervises only the current journal. Rotation releases
// its borrowed wrappers; historical completion and landmarks have independent
// supervisors. An uncertain rotation is retained as an error, never retried.
type mtcFamilyCheckpoint struct {
	family   *mtcFamilyRuntime
	mu       sync.Mutex
	running  atomic.Bool
	selected *mtcruntime.JournalRuntime
	number   uint16
	terminal error
	closed   bool
}

// Step publishes at most one checkpoint and rotates a full, published journal.
// It never waits for a landmark. The result reports checkpoint or rotation work.
func (s *mtcFamilyCheckpoint) Step(ctx context.Context) (bool, error) {
	return s.step(ctx, false)
}

func (s *mtcFamilyCheckpoint) step(ctx context.Context, supervised bool) (bool, error) {
	if s == nil || s.family == nil || ctx == nil {
		return false, errMTCServices
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || (!supervised && s.running.Load()) {
		return false, errMTCServices
	}
	if s.terminal != nil {
		return false, s.terminal
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, number, err := s.family.family.Current(ctx)
	if err != nil {
		return false, err
	}
	if s.selected != nil && s.number != number {
		if err := s.release(); err != nil {
			s.terminal = err
			return false, err
		}
	}
	if s.selected == nil {
		selected, _, err := s.family.forNumber(ctx, number)
		if err != nil {
			return false, err
		}
		s.selected, s.number = selected, number
	}
	// A previously confirmed full head needs no further remote request before
	// rotation. Rotate rechecks the note, independent view and durable bindings.
	rotated, err := s.rotate(ctx)
	if err != nil || rotated {
		return rotated, err
	}
	advanced, err := s.selected.Worker.Step(ctx)
	if err != nil {
		return advanced, err
	}
	rotated, err = s.rotate(ctx)
	return advanced || rotated, err
}

func (s *mtcFamilyCheckpoint) rotate(ctx context.Context) (bool, error) {
	// Exhausting the configured range stops append through the journal's own
	// capacity check. It must not stop completion, landmarks or historical reads.
	if s.number == s.family.config.Last {
		return false, nil
	}
	head, err := s.selected.Journal.State()
	if err != nil || head.Size != s.family.config.Capacity {
		return false, err
	}
	published, err := s.selected.Journal.Published()
	if err != nil || published != head {
		return false, err
	}
	_, pending, err := s.selected.Journal.Pending()
	if err != nil || pending {
		return false, err
	}
	if s.family.fenced != nil {
		effects, err := s.family.owner.NewMTCSQLJournalEffectClaimer(authorityRoleTable, head.Origin)
		if err != nil {
			return false, err
		}
		if err := s.selected.Journal.AuthorizePublicCheckpoint(effects, head); err != nil {
			return false, err
		}
	}
	trust := s.family.base.Runtime.Trust
	_, err = s.family.family.Rotate(ctx, s.number, s.family.views,
		trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
	if err != nil {
		s.terminal = fmt.Errorf("MTC family rotation from journal %d: %w", s.number, err)
		return false, s.terminal
	}
	if err := s.release(); err != nil {
		s.terminal = err
		return true, err
	}
	return true, nil
}

// release is called under mu after all uses of the selected worker have ended.
func (s *mtcFamilyCheckpoint) release() error {
	err := s.selected.Close()
	s.selected, s.number = nil, 0
	return err
}

// Run owns one timer and no detached work. Checkpoint retries follow the
// existing worker policy; rotation failures are terminal on their first return.
func (s *mtcFamilyCheckpoint) Run(ctx context.Context, interval time.Duration, maxRetries int) error {
	if s == nil || s.family == nil || ctx == nil || interval <= 0 || maxRetries < 0 ||
		!s.running.CompareAndSwap(false, true) {
		return errMTCServices
	}
	defer s.running.Store(false)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	mirrorOffline := false
	for {
		_, err := s.step(ctx, true)
		s.mu.Lock()
		terminal := s.terminal
		closed := s.closed
		s.mu.Unlock()
		if terminal != nil {
			return terminal
		}
		if closed {
			return errMTCServices
		}
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), err)
		}
		if err == nil {
			failures, mirrorOffline = 0, false
		} else if worker.IsIdleMirrorUnavailable(err) {
			if !mirrorOffline {
				log.Print("MTC mirror unavailable at idle checkpoint")
			}
			mirrorOffline = true
		} else {
			failures++
		}
		if failures > maxRetries {
			return fmt.Errorf("MTC family worker blocked after %d failures: %w", failures, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close is called after Run has returned. Authority and view stores remain
// owned by the CA and available to the other supervised services.
func (s *mtcFamilyCheckpoint) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running.Load() {
		return errMTCServices
	}
	s.closed = true
	return s.release()
}
