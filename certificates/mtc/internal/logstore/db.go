// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package logstore selects one journal's records in an already owned nosql
// store. It owns no handles, performs no retry, and grants no append permission.
package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"

	"github.com/smallstep/nosql/database"
)

var ErrScope = errors.New("mtc log store: invalid scope or record")

const prefixBytes = 3
const maxLogicalKeyBytes = 255 - prefixBytes

type boundedStore interface {
	database.DB
	database.ContextUpdater
	database.ContextBoundedReader
	ScanRangeContext(context.Context, []byte, database.RangeOptions, func(*database.Entry) error) error
}

// DB borrows its owner's connection and translates keys only in the declared
// per-log tables. Shared tables permit atomic comparisons with the family
// catalog. Unknown tables, schema mutations and unbounded lists are refused.
// All logs of a newly initialized family use this format, including log 1.
// An existing single-log store must not be silently relabeled with this view.
type DB struct {
	store  boundedStore
	prefix [prefixBytes]byte
	tables map[string]bool // true is per-log; false is explicitly shared.
}

func New(store database.DB, number uint16, perLog, shared [][]byte) (*DB, error) {
	if store == nil || number == 0 || len(perLog) == 0 {
		return nil, ErrScope
	}
	value := reflect.ValueOf(store)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, ErrScope
	}
	bounded, ok := store.(boundedStore)
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	scope := &DB{store: bounded, tables: make(map[string]bool)}
	scope.prefix[0] = 1 // Key format version; number zero is never a journal.
	binary.BigEndian.PutUint16(scope.prefix[1:], number)
	for i, group := range [][][]byte{perLog, shared} {
		for _, name := range group {
			if err := database.ValidateRecord(name, []byte{1}, []byte{}); err != nil {
				return nil, ErrScope
			}
			if _, duplicate := scope.tables[string(name)]; duplicate {
				return nil, ErrScope
			}
			scope.tables[string(name)] = i == 0
		}
	}
	return scope, nil
}

func (s *DB) key(table, key []byte) ([]byte, error) {
	if s == nil || s.store == nil || len(key) == 0 || len(key) > maxLogicalKeyBytes {
		return nil, ErrScope
	}
	scoped, found := s.tables[string(table)]
	if !found {
		return nil, ErrScope
	}
	if !scoped {
		return bytes.Clone(key), nil
	}
	result := make([]byte, prefixBytes+len(key))
	copy(result, s.prefix[:])
	copy(result[prefixBytes:], key)
	return result, nil
}

func (*DB) Open(string, ...database.Option) error { return database.ErrOpNotSupported }
func (*DB) CreateTable([]byte) error              { return database.ErrOpNotSupported }
func (*DB) DeleteTable([]byte) error              { return database.ErrOpNotSupported }
func (*DB) List([]byte) ([]*database.Entry, error) {
	return nil, database.ErrOpNotSupported
}

// Close does not close the borrowed owner's handle. Its shutdown remains
// visible to every outstanding view through the underlying read/write errors.
func (*DB) Close() error { return nil }

func (s *DB) Get(table, key []byte) ([]byte, error) {
	return s.GetBounded(table, key, database.MaxBoundedGetValueBytes)
}

func (s *DB) GetBounded(table, key []byte, limit int) ([]byte, error) {
	return s.GetBoundedContext(context.Background(), table, key, limit)
}

func (s *DB) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	if err := database.ValidateContextBoundedGet(ctx, key, limit); err != nil {
		return nil, err
	}
	physical, err := s.key(table, key)
	if err != nil {
		return nil, err
	}
	return s.store.GetBoundedContext(ctx, table, physical, limit)
}

func (s *DB) ListPage(table, after []byte, limit, maxValueBytes int) ([]*database.Entry, error) {
	return s.ListPageContext(context.Background(), table, after, limit, maxValueBytes)
}

func (s *DB) ListPageContext(ctx context.Context, table, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateContextListPage(ctx, after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	if s == nil || s.store == nil || len(after) > maxLogicalKeyBytes {
		return nil, ErrScope
	}
	scoped, found := s.tables[string(table)]
	if !found {
		return nil, ErrScope
	}
	first := []byte{0}
	var last []byte
	if scoped {
		first = bytes.Clone(s.prefix[:])
		last = prefixEnd(s.prefix[:])
	}
	if len(after) > 0 {
		physical, err := s.key(table, after)
		if err != nil {
			return nil, err
		}
		if len(after) == maxLogicalKeyBytes {
			first = prefixEnd(physical)
		} else {
			first = append(physical, 0)
		}
		if first == nil || last != nil && bytes.Compare(first, last) >= 0 {
			return nil, nil
		}
	}
	options := database.RangeOptions{
		First: first, Last: last, Limit: int64(limit), MaxValueBytes: maxValueBytes,
	}
	var entries []*database.Entry
	err := s.store.ScanRangeContext(ctx, table, options, func(entry *database.Entry) error {
		if entry == nil || !bytes.Equal(entry.Bucket, table) {
			return ErrScope
		}
		key := entry.Key
		if scoped {
			if !bytes.HasPrefix(key, s.prefix[:]) {
				return ErrScope
			}
			key = key[prefixBytes:]
		}
		if len(key) == 0 || len(key) > maxLogicalKeyBytes {
			return ErrScope
		}
		entries = append(entries, &database.Entry{
			Bucket: bytes.Clone(table), Key: bytes.Clone(key), Value: entry.Value,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// prefixEnd is the smallest exclusive upper bound for all keys with prefix.
func prefixEnd(prefix []byte) []byte {
	result := bytes.Clone(prefix)
	for i := len(result) - 1; i >= 0; i-- {
		if result[i] != 255 {
			result[i]++
			return result[:i+1]
		}
	}
	return nil
}

func (s *DB) AuthorityFenceHealth() error {
	if s == nil || s.store == nil {
		return ErrScope
	}
	owner, ok := s.store.(interface{ AuthorityFenceHealth() error })
	if !ok {
		return database.ErrOpNotSupported
	}
	return owner.AuthorityFenceHealth()
}
