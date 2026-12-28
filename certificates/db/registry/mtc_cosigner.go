// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

type mtcCosignerRecord struct {
	ID     []byte
	Role   string
	Public []byte
}

// A cosigner ID identifies its role, key and signature parameters, even after
// another mirror becomes current. Keep these public bindings in the existing
// registry transaction; material reservations alone do not establish them.
func (s *Store) bindMTCCosigner(tx transaction, id []byte, key identity.PublicKey, role string, write bool) error {
	if _, err := certificate.Name(id); err != nil ||
		(role != "mtc-ca" && role != "mtc-mirror") || len(key.Canonical()) == 0 {
		return ErrInvalid
	}
	want := mtcCosignerRecord{
		ID:     id,
		Role:   role,
		Public: key.Canonical(),
	}
	index := s.config.index("mtc-cosigner", id)
	current, err := read[mtcCosignerRecord](tx, index)
	if err == ErrMissing {
		if !write {
			return nil
		}
		return insert(tx, index, want)
	}
	if err != nil {
		return err
	}
	if current.Role != want.Role || !bytes.Equal(current.ID, want.ID) || !bytes.Equal(current.Public, want.Public) {
		return ErrConflict
	}
	return nil
}
