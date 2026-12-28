// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "bytes"

// The owner has stopped dispatching this call. Its immutable reservation and
// authorization remain evidence of uncertainty, even without returned bytes.
// Clearing the pending pointer permits only a higher, independently reserved
// number. A durable result must remain available for observation.
func (s *Store) clearIncompleteCRL(tx transaction, r CRLReservation) error {
	h, err := s.crlHead(tx, r.Scope)
	if err != nil {
		return err
	}
	if h.Pending == nil || *h.Pending != r || present(h.Staged) {
		return nil
	}
	h.Pending = nil
	return s.updateCRL(tx, h)
}

// Called when installing the service guard, under exclusive ownership
// and after checking the site's identity. There can be no live producer in
// this guard. Read-only store inspection never calls this cleanup.
// Walk one row at a time; only current head pointers change.
// No signature, append, readback or network operation is performed.
func (s *Store) cleanIncompleteCRLs() error {
	return s.runPublication(func(tx transaction) error {
		prefix := s.config.index("crl-head")
		return tx.walk(func(key, raw []byte) error {
			if !bytes.HasPrefix(key, prefix) {
				return nil
			}
			var h CRLStatus
			if canonical(raw, &h) != nil || !bytes.Equal(key, s.config.index("crl-head", h.Scope[:])) {
				return ErrStore
			}
			if h.Pending == nil || present(h.Staged) {
				return nil
			}
			return s.clearIncompleteCRL(tx, *h.Pending)
		})
	})
}
