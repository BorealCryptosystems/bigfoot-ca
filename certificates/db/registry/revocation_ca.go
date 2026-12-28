// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func (s *Store) recordCAKeyRevocation(r RevocationRequest) error {
	target := r.CAKey
	if target == nil || r.Issuance != uuid.Nil || r.Reason != 2 || s.importing || r.At.Nanosecond() != 0 || r.At.Location() != time.UTC {
		return ErrInvalid
	}
	key, err := identity.ParseSPKI(target.SPKI)
	if err != nil {
		return ErrInvalid
	}
	d := CompromiseDeclaration{
		ID:         target.ID,
		Authority:  r.Authority,
		Epoch:      r.Epoch,
		Revision:   r.Revision,
		KeyVersion: target.Version,
		Key:        target.Key,
		Component:  r.Component,
		Actor:      r.Actor,
		Proof:      r.Proof,
		At:         r.At,
	}
	return s.withBlock(key, r.Component, func() error {
		return s.run(true, func(tx transaction) error {
			return s.blockKey(tx, key, d, LocalCACompromise)
		})
	})
}
