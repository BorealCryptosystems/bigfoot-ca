// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nssstore

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
)

func rollback(tx *sql.Tx) error {
	err := tx.Rollback()
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}

// Insert adds an object and its metadata. Private objects and their metadata
// share one key-file transaction. Public objects with metadata span two files:
// the key file commits first, as in the NSS consumer's existing contract.
// No atomicity across files or automatic retry is claimed.
func (s *Store) Insert(ctx context.Context, area Area, record Record, metadata []Metadata) (err error) {
	if err := checkContext(ctx); err != nil {
		return err
	}
	_, table, err := s.target(area)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(record.Attributes))
	for name := range record.Attributes {
		if !s.allowed[name] {
			return ErrInvalid
		}
		names = append(names, name)
	}
	sort.Strings(names)
	cols := []string{"id"}
	args := []any{record.ID}
	params := []string{"?"}
	for _, name := range names {
		cols = append(cols, name)
		args = append(args, record.Attributes[name])
		params = append(params, "?")
	}
	certTx, err := s.cert.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rollback(certTx)) }()
	keyTx, err := s.key.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rollback(keyTx)) }()
	tx := certTx
	if area == Private {
		tx = keyTx
	}
	query := "INSERT INTO " + table + " (" + strings.Join(cols, ", ") + ") VALUES (" + strings.Join(params, ", ") + ")"
	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return err
	}
	for _, item := range metadata {
		if _, err := keyTx.ExecContext(ctx, "INSERT INTO metaData (id, item1, item2) VALUES (?, ?, ?)", item.ID, item.Item1, item.Item2); err != nil {
			return err
		}
	}
	if err := keyTx.Commit(); err != nil {
		return err
	}
	return certTx.Commit()
}

// Delete removes one object; missing IDs are already absent and succeed.
// Associated metadata is managed explicitly by the caller.
func (s *Store) Delete(ctx context.Context, area Area, id uint32) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	conn, table, err := s.target(area)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "DELETE FROM "+table+" WHERE id = ?", id)
	return err
}

// DeleteMetadata removes a metadata entry, succeeding when already absent.
func (s *Store) DeleteMetadata(ctx context.Context, id string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	_, err := s.key.ExecContext(ctx, "DELETE FROM metaData WHERE id = ?", id)
	return err
}

// Reset removes objects and metadata except the password entry. It commits
// the certificate file before the key file; it is not a cross-file transaction.
// Begin, execution and commit failures are returned without replay.
func (s *Store) Reset(ctx context.Context) (err error) {
	if err := checkContext(ctx); err != nil {
		return err
	}
	certTx, err := s.cert.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rollback(certTx)) }()
	keyTx, err := s.key.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rollback(keyTx)) }()
	if _, err := certTx.ExecContext(ctx, "DELETE FROM nssPublic"); err != nil {
		return err
	}
	if _, err := keyTx.ExecContext(ctx, "DELETE FROM nssPrivate"); err != nil {
		return err
	}
	if _, err := keyTx.ExecContext(ctx, "DELETE FROM metaData WHERE id <> ?", "password"); err != nil {
		return err
	}
	if err := certTx.Commit(); err != nil {
		return err
	}
	return keyTx.Commit()
}
