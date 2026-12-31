// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// BeginConversion creates an isolated destination, never an in-place
// migration. source is the approved offline inventory digest. Use the
// validated original authority UUID or an explicitly assigned UUID.
func BeginConversion(dir string, engine Engine, plan, configuration, source Digest, authority uuid.UUID) (Site, error) {
	if !present(source) || !validID(authority) {
		return Site{}, ErrInvalid
	}
	return beginSite(dir, engine, plan, configuration, source, authority)
}

// OpenConversion is reserved for the offline migration owner. A conversion
// cannot serve live requests or allocate new serials. The original is never
// opened by the destination registry.
func OpenConversion(dir string, c Config) (*Store, error) {
	if !present(c.Site.Source) {
		return nil, ErrInvalid
	}
	return openSite(dir, c, true)
}

func checkMode(tx transaction, c Config, importing bool) error {
	if checkMarker(tx, c) != nil {
		return ErrStore
	}
	if !present(c.Site.Source) {
		if importing {
			return ErrConflict
		}
		return nil
	}
	sealed, err := read[Digest](tx, c.index("conversion-seal"))
	if importing && err == ErrMissing {
		return nil
	}
	if !importing && err == nil && sealed == c.Site.Source {
		return nil
	}
	return ErrConflict
}

// Import adds an already issued, verified public leaf with its original
// reference. Only the offline conversion owner may introduce a repeated
// serial under different names, never a repeated name/serial pair.
func (s *Store) Import(id uuid.UUID, r Request, der []byte, at time.Time) error {
	if !s.importing || !validID(id) || !r.valid() {
		return ErrInvalid
	}
	subject, err := identity.ParseSPKI(r.SPKI)
	if err != nil {
		return ErrInvalid
	}
	chain, err := s.LoadPath(r.Path)
	if err != nil {
		return err
	}
	if err = verifyResult(r, chain, der, at); err != nil {
		return err
	}
	return s.run(true, func(tx transaction) error {
		if err := s.reserve(tx, Reservation{ID: id, Request: r, Historical: true}, subject); err != nil {
			return err
		}
		if err := s.saveReceipt(tx, id, der); err != nil {
			return err
		}
		return s.recordImport(tx, importedLeaf)
	})
}

// SealConversion records the offline owner's independent reconciliation
// against the approved inventory. This does not perform that audit. It
// permanently disables import. Close this handle before opening for service.
func (s *Store) SealConversion(reconciled Digest) error {
	if !s.importing || !present(reconciled) || s.config.Site.Source != reconciled {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		return insert(tx, s.config.index("conversion-seal"), reconciled)
	})
}

func checkLiveMode(tx transaction, c Config, importing bool) error {
	return checkMode(tx, c, importing)
}
