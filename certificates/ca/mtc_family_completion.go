// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
)

// Bound empty-queue inspection per pass independently of the total log count.
const mtcCompletionHistoryScan = 64

type mtcJournalCompletion struct {
	number  uint16
	runtime *mtcruntime.JournalRuntime
	service *acme.MTCCompletionService
}

// mtcFamilyCompletion owns at most two borrowed runtimes: the current journal
// and one closed journal with pending references. Its cursors are transient;
// durable order bindings select each operation's original journal after restart.
type mtcFamilyCompletion struct {
	family    *mtcFamilyRuntime
	database  acme.DB
	authority *authority.Authority
	pageSize  int
	mu        sync.Mutex
	running   atomic.Bool
	closed    bool
	current   *mtcJournalCompletion
	history   *mtcJournalCompletion
	next      uint16
}

func newMTCFamilyCompletion(family *mtcFamilyRuntime, database acme.DB,
	a *authority.Authority, pageSize int,
) (*mtcFamilyCompletion, error) {
	store, ok := database.(*acmeNoSQL.DB)
	if family == nil || a == nil || pageSize <= 0 || !ok ||
		!store.SharesAuthorityStore(family.owner) || a.GetDatabase() != family.owner {
		return nil, errMTCServices
	}
	return &mtcFamilyCompletion{
		family:    family,
		database:  database,
		authority: a,
		pageSize:  pageSize,
		next:      1,
	}, nil
}

func (s *mtcFamilyCompletion) open(ctx context.Context, number uint16) (*mtcJournalCompletion, error) {
	selected, _, err := s.family.forNumber(ctx, number)
	if err != nil {
		return nil, err
	}
	service, err := acme.NewMTCCompletionService(s.database, s.authority, selected.Issuer, s.pageSize)
	if err != nil {
		return nil, errors.Join(err, selected.Close())
	}
	return &mtcJournalCompletion{
		number:  number,
		runtime: selected,
		service: service,
	}, nil
}

// Step examines one current page first, then at most one historical page.
// A closed empty queue is retired from this supervisor: new bindings to it are
// already forbidden by the journal's catalog comparison. No append is retried.
func (s *mtcFamilyCompletion) Step(ctx context.Context) (int, error) {
	return s.step(ctx, false)
}

func (s *mtcFamilyCompletion) step(ctx context.Context, supervised bool) (int, error) {
	if s == nil || s.family == nil || ctx == nil {
		return 0, errMTCServices
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || (!supervised && s.running.Load()) {
		return 0, errMTCServices
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	_, number, err := s.family.family.Current(ctx)
	if err != nil {
		return 0, err
	}
	if s.current != nil && s.current.number != number {
		if err := s.current.runtime.Close(); err != nil {
			return 0, err
		}
		s.current = nil
	}
	if s.current == nil {
		s.current, err = s.open(ctx, number)
		if err != nil {
			return 0, err
		}
	}
	count, err := s.current.service.Step(ctx)
	if err != nil {
		return count, fmt.Errorf("MTC current journal %d completion: %w", number, err)
	}
	if err := s.selectHistory(ctx, number); err != nil {
		return count, err
	}
	if s.history == nil {
		return count, nil
	}
	examined, err := s.history.service.Step(ctx)
	if err != nil {
		return count + examined, fmt.Errorf("MTC historical journal %d completion: %w", s.history.number, err)
	}
	if examined == 0 {
		// End of the cursor is not proof that the queue is empty: an earlier
		// page may still contain an unfinished request. Check from the start.
		refs, err := s.history.runtime.Issuer.ACMEOrdersAfter([32]byte{}, 1)
		if err != nil {
			return count, err
		}
		if len(refs) == 0 {
			if err := s.history.runtime.Close(); err != nil {
				return count, err
			}
			s.history = nil
			s.next++ // next < number <= 65535, so this cannot wrap.
		}
	}
	return count + examined, nil
}

func (s *mtcFamilyCompletion) selectHistory(ctx context.Context, current uint16) error {
	if s.history != nil {
		return nil
	}
	for inspected := 0; s.next < current && inspected < mtcCompletionHistoryScan; inspected++ {
		limits := s.family.base.Runtime.Trust.Limits
		journal, err := s.family.family.Journal(ctx, s.next, limits.MaxCertificateBytes, limits.MaxCertificateBytes)
		if err != nil {
			return err
		}
		refs, readErr := journal.ACMEOrdersAfter([32]byte{}, 1)
		if err := errors.Join(readErr, journal.Close()); err != nil {
			return err
		}
		if len(refs) == 0 {
			s.next++
			continue
		}
		s.history, err = s.open(ctx, s.next)
		return err
	}
	return nil
}

// Run replaces the single-journal completion loop with bounded family work.
// The CA supervises this call and drains it before closing the borrowed stores.
func (s *mtcFamilyCompletion) Run(ctx context.Context, interval time.Duration, maxRetries int) error {
	if s == nil || ctx == nil || interval <= 0 || maxRetries < 0 ||
		!s.running.CompareAndSwap(false, true) {
		return errMTCServices
	}
	defer s.running.Store(false)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for {
		_, err := s.step(ctx, true)
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), err)
		}
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return errMTCServices
		}
		if err != nil {
			failures++
			if failures > maxRetries {
				return fmt.Errorf("MTC family completion stopped after %d failures: %w", failures, err)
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

func (s *mtcFamilyCompletion) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running.Load() {
		return errMTCServices
	}
	s.closed = true
	var currentErr, historyErr error
	if s.current != nil {
		currentErr = s.current.runtime.Close()
		s.current = nil
	}
	if s.history != nil {
		historyErr = s.history.runtime.Close()
		s.history = nil
	}
	return errors.Join(currentErr, historyErr)
}
