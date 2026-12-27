// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package snapshot collects a bounded logical inventory for storage drivers.
package snapshot

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

type Collector struct {
	rows      database.SnapshotRows
	markers   map[string]bool
	remaining int
	budget    int
	ctx       context.Context
}

func New(ctx context.Context, limits database.SnapshotLimits) (*Collector, error) {
	if ctx == nil || limits.Validate() != nil {
		return nil, database.ErrInvalidSnapshot
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &Collector{
		rows:      make(database.SnapshotRows),
		markers:   make(map[string]bool),
		remaining: limits.MaxRows,
		budget:    limits.MaxBytes,
		ctx:       ctx,
	}, nil
}

// Budget bounds a native value before it is copied or decoded.
func (collector *Collector) Budget() int { return collector.budget }

func (collector *Collector) Append(table, key, value []byte) error {
	if err := collector.ctx.Err(); err != nil {
		return err
	}
	if collector.remaining <= 0 || len(table) == 0 || len(table) > collector.budget ||
		len(key) > collector.budget-len(table) || len(value) > collector.budget-len(table)-len(key) {
		return database.ErrInvalidSnapshot
	}
	collector.remaining--
	collector.budget -= len(table) + len(key) + len(value)
	if collector.rows[string(table)] == nil {
		collector.rows[string(table)] = make(map[string][]byte)
	}
	if len(key) == 0 {
		if len(value) != 0 || collector.markers[string(table)] {
			return database.ErrInvalidSnapshot
		}
		collector.markers[string(table)] = true
		return nil
	}
	entries := collector.rows[string(table)]
	if _, found := entries[string(key)]; found {
		return database.ErrInvalidSnapshot
	}
	entries[string(key)] = bytes.Clone(value)
	return nil
}

// Badger decodes the driver's two separately length-prefixed fields.
// A marker consists only of the nonempty table field, with an empty value.
func (collector *Collector) Badger(raw, value []byte) error {
	if len(raw) < 3 {
		return database.ErrInvalidSnapshot
	}
	size := int(binary.LittleEndian.Uint16(raw))
	if size == 0 || size > len(raw)-2 {
		return database.ErrInvalidSnapshot
	}
	table, rest := raw[2:2+size], raw[2+size:]
	if len(rest) == 0 {
		return collector.Append(table, nil, value)
	}
	if len(rest) < 3 || int(binary.LittleEndian.Uint16(rest)) != len(rest)-2 {
		return database.ErrInvalidSnapshot
	}
	return collector.Append(table, rest[2:], value)
}

func (collector *Collector) Finish() (database.SnapshotRows, error) {
	if err := collector.ctx.Err(); err != nil {
		return nil, err
	}
	if len(collector.rows) == 0 || len(collector.markers) != len(collector.rows) {
		return nil, database.ErrInvalidSnapshot
	}
	return collector.rows, nil
}
