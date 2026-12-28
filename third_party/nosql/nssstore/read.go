// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nssstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Selection restricts an object read by ID and/or exact attribute bytes.
// Nil ID and an empty Equal map select all objects. No SQL syntax is accepted.
type Selection struct {
	ID    *uint32
	Equal map[string][]byte
}

func (s *Store) where(selection Selection) (string, []any, error) {
	clauses := []string{}
	args := []any{}
	if selection.ID != nil {
		clauses = append(clauses, "id = ?")
		args = append(args, *selection.ID)
	}
	names := make([]string, 0, len(selection.Equal))
	for name := range selection.Equal {
		if !s.allowed[name] {
			return "", nil, ErrInvalid
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		clauses = append(clauses, name+" = ?")
		args = append(args, selection.Equal[name])
	}
	if len(clauses) == 0 {
		return "", args, nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, nil
}

// Read visits matching objects while owning and closing the cursor. A callback
// error stops immediately and is returned unchanged in the error chain. Each
// record owns its bytes; no cursor or native transaction escapes this method.
// An empty selection result succeeds; Get distinguishes a missing object.
func (s *Store) Read(ctx context.Context, area Area, selection Selection, visit func(Record) error) (err error) {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if visit == nil {
		return ErrInvalid
	}
	conn, table, err := s.target(area)
	if err != nil {
		return err
	}
	where, args, err := s.where(selection)
	if err != nil {
		return err
	}
	cols := append([]string{"id"}, s.columns...)
	rows, err := conn.QueryContext(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM "+table+where, args...)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var id sql.NullInt64
		values := make([]sql.Null[[]byte], len(s.columns))
		dest := make([]any, len(values)+1)
		dest[0] = &id
		for i := range values {
			dest[i+1] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		if !id.Valid || id.Int64 < 0 || id.Int64 > math.MaxUint32 {
			return fmt.Errorf("NSS object identifier: %w", ErrInvalid)
		}
		record := Record{ID: uint32(id.Int64), Attributes: make(map[string][]byte)}
		for i, value := range values {
			if value.Valid {
				record.Attributes[s.columns[i]] = value.V
			}
		}
		if err := visit(record); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Get returns one object. Absence matches database.ErrNotFound and sql.ErrNoRows.
func (s *Store) Get(ctx context.Context, area Area, id uint32) (Record, error) {
	var result Record
	found := false
	err := s.Read(ctx, area, Selection{ID: &id}, func(record Record) error {
		result, found = record, true
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	if !found {
		return Record{}, notFound(sql.ErrNoRows)
	}
	return result, nil
}

// Metadata reads one entry; missing entries match database.ErrNotFound.
func (s *Store) Metadata(ctx context.Context, id string) (Metadata, error) {
	if err := checkContext(ctx); err != nil {
		return Metadata{}, err
	}
	result := Metadata{ID: id}
	err := s.key.QueryRowContext(ctx, "SELECT item1, item2 FROM metaData WHERE id = ?", id).Scan(&result.Item1, &result.Item2)
	return result, notFound(err)
}

// MetadataIDs lists IDs only, without exposing metadata values.
func (s *Store) MetadataIDs(ctx context.Context) (ids []string, err error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	rows, err := s.key.QueryContext(ctx, "SELECT id FROM metaData ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
