// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"

	"github.com/google/uuid"
)

// Digest identifies public DER or a canonical, non-secret application
// reference. Callers must never put credentials or private key bytes here.
type Digest = [sha256.Size]byte

const (
	// The largest accepted signed object is 1 MiB. Leave room for its
	// base64 encoding, bounded SPKI/name metadata and fixed-size references.
	maxDER      = 1 << 20
	maxRecord   = 2 << 20
	maxIndexKey = 1024
)

func present(d Digest) bool { return d != Digest{} }

func validID(id uuid.UUID) bool { return id != uuid.Nil }

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// Index keys use one schema byte and uint32 big-endian lengths. Callers
// use fixed field counts and bounded values, never textual delimiters.
func encode(fields ...[]byte) []byte {
	if len(fields) == 0 {
		return nil
	}
	out := []byte{1}
	for _, field := range fields {
		if len(field) > maxIndexKey-len(out)-4 {
			return nil
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return out
}

func decode(raw []byte, arity int) ([][]byte, error) {
	if len(raw) < 5 || len(raw) > maxIndexKey || raw[0] != 1 || arity <= 0 || arity > (len(raw)-1)/4 {
		return nil, ErrInvalid
	}
	raw = raw[1:]
	fields := make([][]byte, 0, arity)
	for len(raw) > 0 {
		if len(raw) < 4 || len(fields) >= arity {
			return nil, ErrInvalid
		}
		n := binary.BigEndian.Uint32(raw)
		raw = raw[4:]
		if uint64(n) > uint64(len(raw)) {
			return nil, ErrInvalid
		}
		fields = append(fields, bytes.Clone(raw[:n]))
		raw = raw[n:]
	}
	if len(fields) != arity {
		return nil, ErrInvalid
	}
	return fields, nil
}

func (c Config) index(domain string, fields ...[]byte) []byte {
	return encode(append([][]byte{c.Site.Authority[:], []byte(c.Site.Role), []byte(domain)}, fields...)...)
}

func canonical(data []byte, v any) error {
	if len(data) == 0 || len(data) > maxRecord || json.Unmarshal(data, v) != nil {
		return ErrStore
	}
	rebuilt, err := json.Marshal(v)
	if err != nil || !bytes.Equal(data, rebuilt) {
		return ErrStore
	}
	return nil
}

func read[T any](tx transaction, k []byte) (T, error) {
	var v T
	if len(k) == 0 {
		return v, ErrInvalid
	}
	raw, err := tx.get(k)
	if err != nil {
		return v, err
	}
	if canonical(raw, &v) != nil {
		var empty T
		return empty, ErrStore
	}
	return v, nil
}

func write(tx transaction, k []byte, value any) error {
	if len(k) == 0 {
		return ErrInvalid
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxRecord {
		return ErrInvalid
	}
	if tx.set(k, data) != nil {
		return ErrStore
	}
	return nil
}

func insert(tx transaction, k []byte, value any) error {
	if len(k) == 0 {
		return ErrInvalid
	}
	if _, err := tx.get(k); err != ErrMissing {
		if err == nil {
			return ErrConflict
		}
		return err
	}
	return write(tx, k, value)
}

func validCounter(n uint64) bool { return n > 0 && n <= math.MaxInt64 }
