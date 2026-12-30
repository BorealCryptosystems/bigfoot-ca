// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// Engine identifies the selected storage format. It cannot be changed on reopen.
type Engine string

const (
	Bolt       Engine = "bbolt"
	BadgerV1   Engine = "badgerv1"
	BadgerV2   Engine = "badgerv2"
	PostgreSQL Engine = "postgresql"
	MySQL      Engine = "mysql"
	Memory     Engine = "memory"
)

var (
	ErrInvalid   = errors.New("registry: invalid input")
	ErrStore     = errors.New("registry: unavailable or inconsistent store")
	ErrConflict  = errors.New("registry: immutable binding or reservation conflict")
	ErrMissing   = errors.New("registry: no matching record")
	ErrAmbiguous = errors.New("registry: qualified reference required")
	ErrClosed    = errors.New("registry: closed")
	ErrBusy      = errors.New("registry: site already owned")
	ErrUncertain = errors.New("registry: storage outcome unknown; observe the durable result, do not repeat the operation")
)

// Values belong to the transaction. All data crossing this boundary is copied.
type transaction struct {
	serverNow func() (time.Time, error)
	peer      func(Config) (transaction, error)
	walk      func(func([]byte, []byte) error) error
	get       func([]byte) ([]byte, error)
	set       func([]byte, []byte) error
}
type backend struct {
	view, update func(func(transaction) error) error
	close        func() error
}

// Store owns the site until Close. Only short index mutations are serialized.
// Never hold a write transaction while waiting for a signer or provider.
type Store struct {
	// The registry owns the clock. Set at open and never replaced by a
	// request, configuration field or provider.
	now       func() time.Time
	effects   atomic.Pointer[Guard]
	mu        sync.RWMutex
	writer    sync.Mutex
	db        backend
	owner     io.Closer
	closed    bool
	scope     database.TransactionScope
	config    Config
	importing bool
}

// Close waits for current storage transactions. A closed store cannot be reused.
func (s *Store) Close() error {
	if g := s.effects.Load(); g != nil {
		g.mu.Lock()
		if len(g.running) > 0 || slices.ContainsFunc(g.queue, func(t *ticket) bool { return t.continuation }) {
			g.mu.Unlock()
			return ErrBusy
		}
		g.closed = true
		g.signal()
		g.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db.close == nil {
		return ErrClosed
	}
	err := s.db.close()
	var release error
	if s.owner != nil {
		release = s.owner.Close()
	}
	s.closed = true
	s.owner = nil
	if err != nil || release != nil {
		return ErrStore
	}
	return nil
}

func (s *Store) run(write bool, action func(transaction) error) error {
	return s.execute(write, action)
}

// Publication uses the same owned backend transaction.
func (s *Store) runPublication(action func(transaction) error) error {
	return s.execute(true, action)
}

func (s *Store) execute(write bool, action func(transaction) error) error {
	if write {
		s.writer.Lock()
		defer s.writer.Unlock()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db.close == nil {
		return ErrClosed
	}
	op := s.db.view
	if write {
		op = s.db.update
	}
	var inner error
	err := op(func(t transaction) error {
		inner = checkMode(t, s.config, s.importing)
		if inner == nil {
			if g := s.effects.Load(); g != nil && g.shared {
				inner = g.replicas[s].current(t)
			}
		}
		if inner == nil {
			inner = action(t)
		}
		return inner
	})
	if errors.Is(err, database.ErrTransactionAborted) {
		// Keep the safe classification, without leaking native SQL details.
		return database.ErrTransactionAborted
	}
	if inner != nil {
		return inner
	}
	if err != nil {
		if write {
			return ErrUncertain
		}
		return ErrStore
	}
	return nil
}

func openDB(dir string, engine Engine, create, readonly bool) (backend, error) {
	table := []byte("bigfoot-registry-v1")
	db, err := nosql.OpenLocalKeyspace(string(engine), dir, nosql.LocalKeyspaceOptions{
		FileName:     "ledger.db",
		Table:        table,
		ReadOnly:     readonly,
		ExistingOnly: !create,
		// The outer owner lock already excludes other users. Do not wait for
		// a competing maintenance handle beyond one lock polling interval.
		LockTimeout: 50 * time.Millisecond,
		// The registry already holds the site's exclusive OS ownership lock.
		BorrowedReadLock: readonly,
	})
	if err != nil {
		return backend{}, errors.Join(ErrStore, err)
	}
	return transactionalBackend(db, table, create)
}
