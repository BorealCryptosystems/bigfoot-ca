// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CRLs may exceed a certificate record. Keep the existing list bound
// without increasing the maximum accepted size of unrelated records.
// The length, fragments and referring observation commit together.
func (s *Store) saveList(tx transaction, der []byte) error {
	if len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes {
		return ErrInvalid
	}
	hash := sha256.Sum256(der)
	if err := immutableBytes(tx, s.config.index("list-size", hash[:]), number(uint64(len(der)))); err != nil {
		return err
	}
	for i := 0; i < len(der); i += maxDER {
		k := s.config.index("list-part", hash[:], number(uint64(i)))
		if err := immutableBytes(tx, k, der[i:min(i+maxDER, len(der))]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) loadList(tx transaction, hash Digest) ([]byte, error) {
	raw, err := tx.get(s.config.index("list-size", hash[:]))
	if err != nil || len(raw) != 8 {
		return nil, ErrStore
	}
	size := binary.BigEndian.Uint64(raw)
	if size == 0 || size > composite.MaxCompositeCRLDERBytes {
		return nil, ErrStore
	}
	data := make([]byte, 0, int(size))
	for i := 0; i < int(size); i += maxDER {
		part, err := tx.get(s.config.index("list-part", hash[:], number(uint64(i))))
		if err != nil || len(part) != min(maxDER, int(size)-i) {
			return nil, ErrStore
		}
		data = append(data, part...)
	}
	if sha256.Sum256(data) != hash {
		return nil, ErrStore
	}
	return data, nil
}
