// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// Engine identifies one local storage format. It cannot be changed on reopen.
type Engine string

const (
	Bolt     Engine = "bbolt"
	BadgerV1 Engine = "badgerv1"
	BadgerV2 Engine = "badgerv2"
)

var (
	ErrInvalid   = errors.New("registry: invalid input")
	ErrStore     = errors.New("registry: unavailable or inconsistent store")
	ErrConflict  = errors.New("registry: immutable binding or reservation conflict")
	ErrMissing   = errors.New("registry: no matching record")
	ErrAmbiguous = errors.New("registry: qualified reference required")
	ErrClosed    = errors.New("registry: closed")
	ErrBusy      = errors.New("registry: site already owned")
	ErrUncertain = errors.New("registry: storage outcome unknown, reconcile before proceeding")
)

// Values belong to the transaction. All data crossing this boundary is copied.
type transaction struct {
	walk func(func([]byte, []byte) error) error
	get  func([]byte) ([]byte, error)
	set  func([]byte, []byte) error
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
	recovery  *Restoration
	mu        sync.RWMutex
	writer    sync.Mutex
	db        backend
	owner     *os.File
	config    Config
	importing bool
}

// Close waits for current storage transactions. A closed store cannot be reused.
func (s *Store) Close() error {
	if g := s.effects.Load(); g != nil {
		g.mu.Lock()
		if len(g.running) > 0 || g.maintenance {
			g.mu.Unlock()
			return ErrBusy
		}
		g.closed = true
		g.signal()
		g.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owner == nil {
		return ErrClosed
	}
	err := s.db.close()
	release := s.owner.Close()
	s.owner = nil
	if err != nil || release != nil {
		return ErrStore
	}
	return nil
}

func (s *Store) recovering() bool { return s.recovery != nil }

func (s *Store) run(write bool, action func(transaction) error) error {
	if write {
		if s.recovering() {
			return ErrConflict
		}
		// A guard shares key permissions across its immutable participant
		// set. No participant can begin an ordinary effect while recovery
		// of one domain is underway.
		if g := s.effects.Load(); g != nil {
			for _, peer := range g.stores {
				if peer.recovering() {
					return ErrConflict
				}
			}
		}
	}
	return s.execute(write, action)
}

// Publication and evidence reconciliation are the only mutations available
// to an offline recovery handle. No access to a normal issuer is implied.
func (s *Store) runPublication(action func(transaction) error) error {
	return s.execute(true, action)
}

func (s *Store) runReconciliation(action func(transaction) error) error {
	return s.execute(true, action)
}

func (s *Store) execute(write bool, action func(transaction) error) error {
	if write {
		s.writer.Lock()
		defer s.writer.Unlock()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.owner == nil {
		return ErrClosed
	}
	op := s.db.view
	if write {
		op = s.db.update
	}
	var inner error
	err := op(func(t transaction) error {
		inner = checkMode(t, s.config, s.importing)
		if inner == nil && s.recovering() {
			inner = s.checkRecoveryHandle(t)
		}
		if inner == nil {
			inner = action(t)
		}
		return inner
	})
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
	if engine == Bolt {
		return openBolt(filepath.Join(dir, "ledger.db"), create, readonly)
	}
	return openBadger(dir, engine, create, readonly)
}

func openBolt(path string, create, readonly bool) (backend, error) {
	if !create {
		stat, err := os.Lstat(path)
		if err != nil || !stat.Mode().IsRegular() || stat.Size() == 0 {
			return backend{}, ErrStore
		}
	}
	opts := database.FileOptions{
		ReadOnly:     readonly,
		ExistingOnly: !create,
		// The outer owner lock already excludes other users. Do not wait for
		// a competing maintenance handle beyond one lock polling interval.
		LockTimeout: 50 * time.Millisecond,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if create {
				flags |= os.O_EXCL
			} else {
				flags &^= os.O_CREATE
			}
			return os.OpenFile(name, flags, mode)
		},
	}
	db, err := nosql.New(string(Bolt), path, nosql.WithFileOptions(opts))
	if err != nil {
		return backend{}, ErrStore
	}
	return transactionalBackend(db, []byte("bigfoot-registry-v1"), create)
}
