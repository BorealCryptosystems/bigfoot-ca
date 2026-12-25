// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// Index is an opaque, local reverse lookup selector. A hit is a reference
// to a reservation, not proof that a leaf was signed or published.
type Index struct {
	domain   string
	digest   Digest
	material []byte
}

func ByAccount(v Digest) Index     { return Index{domain: "account", digest: v} }
func ByProof(v Digest) Index       { return Index{domain: "proof", digest: v} }
func ByPublication(v Digest) Index { return Index{domain: "publication", digest: v} }
func ByPredecessor(v uuid.UUID) Index {
	if !validID(v) {
		return Index{}
	}
	return Index{domain: "predecessor", digest: sha256.Sum256(v[:])}
}
func ByKey(v identity.PublicKey) Index {
	return Index{domain: "subject", digest: v.Digest(), material: v.Canonical()}
}

type head struct {
	Count    uint64
	Material []byte
}

func (s *Store) indexRequest(tx transaction, v Reservation, key identity.PublicKey) error {
	r := v.Request
	indexes := []Index{ByProof(r.Proof), ByPublication(r.Publication)}
	if present(r.Account) {
		indexes = append(indexes, ByAccount(r.Account))
	}
	if validID(r.Previous) {
		indexes = append(indexes, ByPredecessor(r.Previous))
	}
	for _, part := range append(key.Components(), key) {
		indexes = append(indexes, ByKey(part))
	}
	for _, i := range indexes {
		k := s.config.index("head", []byte(i.domain), i.digest[:])
		h, err := read[head](tx, k)
		if err == ErrMissing {
			h.Material = i.material
		} else if err != nil {
			return err
		}
		if !bytes.Equal(h.Material, i.material) || h.Count >= math.MaxInt64 {
			return ErrConflict
		}
		h.Count++
		if err := insert(tx, s.config.index("entry", []byte(i.domain), i.digest[:], number(h.Count)), v.ID); err != nil {
			return err
		}
		if err := write(tx, k, h); err != nil {
			return err
		}
	}
	return nil
}

// Entries returns up to 256 references in reservation order. Pass zero for
// the first page and the returned ordinal for the next. Cursors are local
// to a selector. Authorization and principal filtering precede external use.
func (s *Store) Entries(index Index, after uint64, limit int) ([]uuid.UUID, uint64, error) {
	if index.domain == "" || !present(index.digest) || limit < 1 || limit > 256 {
		return nil, 0, ErrInvalid
	}
	ids := make([]uuid.UUID, 0, limit)
	cursor := after
	err := s.run(false, func(tx transaction) error {
		h, err := read[head](tx, s.config.index("head", []byte(index.domain), index.digest[:]))
		if err == ErrMissing && after == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if !validCounter(h.Count) || !bytes.Equal(h.Material, index.material) {
			return ErrStore
		}
		if after > h.Count {
			return ErrInvalid
		}
		for cursor < h.Count && len(ids) < limit {
			cursor++
			id, err := read[uuid.UUID](tx, s.config.index("entry", []byte(index.domain), index.digest[:], number(cursor)))
			if err != nil || !validID(id) {
				return ErrStore
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return ids, cursor, nil
}
