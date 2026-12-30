// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

// Provider leases are local resources, never persisted. Signer catalogs drain
// their users before releasing a lease. Opening a candidate cannot close a
// provider still borrowed by the active catalog.
type issuerProviderPool struct {
	mu      sync.Mutex
	entries map[string]*issuerProviderEntry
}

type issuerProviderEntry struct {
	manager apiv1.KeyManager
	users   int
	failed  bool
}

type issuerProviderLease struct {
	pool *issuerProviderPool
	key  string
	once sync.Once
	err  error
}

func (p *issuerProviderPool) acquire(key string, open func() (apiv1.KeyManager, error)) (apiv1.KeyManager, io.Closer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = make(map[string]*issuerProviderEntry)
	}
	e := p.entries[key]
	if e != nil && e.failed {
		return nil, nil, issuers.ErrClose
	}
	if e == nil {
		manager, err := open()
		if err != nil {
			return nil, nil, err
		}
		e = &issuerProviderEntry{manager: manager}
		p.entries[key] = e
	}
	e.users++
	return e.manager, &issuerProviderLease{pool: p, key: key}, nil
}

func (l *issuerProviderLease) Close() error {
	l.once.Do(func() {
		p := l.pool
		p.mu.Lock()
		defer p.mu.Unlock()
		e := p.entries[l.key]
		e.users--
		if e.users == 0 {
			if err := e.manager.Close(); err != nil {
				e.failed = true
				l.err = issuers.ErrClose
			} else {
				delete(p.entries, l.key)
			}
		}
	})
	return l.err
}

func (s *LocalIssuerService) providerPool() *issuerProviderPool {
	s.resources.Lock()
	defer s.resources.Unlock()
	if s.pool == nil {
		s.pool = &issuerProviderPool{}
	}
	return s.pool
}

func (s *LocalIssuerService) releaseManagers() error {
	var err error
	for i := len(s.managers) - 1; i >= 0; i-- {
		err = errors.Join(err, s.managers[i].Close())
	}
	return err
}
