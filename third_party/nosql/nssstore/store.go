// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package nssstore provides typed storage operations for existing NSS SQLite
// key4.db and cert9.db files. It never exposes a native handle or accepts SQL.
// Cryptographic interpretation of PKCS#11 attributes belongs to the caller.
package nssstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/smallstep/nosql/database"
	_ "modernc.org/sqlite"
)

// Area identifies one of the two NSS object tables.
type Area uint8

const (
	Public Area = iota + 1
	Private
)

// ErrInvalid denotes an invalid area, attribute, context or stored identifier.
var ErrInvalid = errors.New("invalid NSS storage input")

// Record contains an object ID and opaque attribute bytes indexed by NSS column
// names. SQL NULL attributes are omitted. Returned bytes belong to the caller.
type Record struct {
	ID         uint32
	Attributes map[string][]byte
}

// Metadata contains the opaque items of one NSS metadata entry.
type Metadata struct {
	ID    string
	Item1 []byte
	Item2 []byte
}

// Store owns both native connections. Close must be called when finished.
type Store struct {
	key     *sql.DB
	cert    *sql.DB
	columns []string
	allowed map[string]bool
}

// Open opens existing files without creating them. recognized is the caller's
// known NSS attribute columns; unknown on-disk columns are ignored. Columns
// must be a lowercase 'a' followed by one to eight hexadecimal digits.
// A failed open closes every connection already acquired.
func Open(ctx context.Context, dir string, recognized []string) (store *Store, err error) {
	if err = checkContext(ctx); err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(recognized))
	for _, name := range recognized {
		if !validColumn(name) {
			return nil, ErrInvalid
		}
		known[name] = true
	}
	s := &Store{allowed: make(map[string]bool)}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	s.key, err = openFile(filepath.Join(dir, "key4.db"))
	if err != nil {
		return nil, fmt.Errorf("open NSS key store: %w", err)
	}
	s.cert, err = openFile(filepath.Join(dir, "cert9.db"))
	if err != nil {
		return nil, fmt.Errorf("open NSS certificate store: %w", err)
	}
	rows, err := s.cert.QueryContext(ctx, "SELECT * FROM nssPublic LIMIT 0")
	if err != nil {
		return nil, err
	}
	cols, scanErr := rows.Columns()
	err = errors.Join(scanErr, rows.Err(), rows.Close())
	if err != nil {
		return nil, err
	}
	for _, name := range cols {
		if known[name] {
			s.columns = append(s.columns, name)
			s.allowed[name] = true
		}
	}
	// Force validation of the key file as well before transferring ownership.
	if _, err = s.Metadata(ctx, "password"); err != nil {
		return nil, err
	}
	return s, nil
}

func openFile(name string) (*sql.DB, error) {
	absolute, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	path := filepath.ToSlash(absolute)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw"}
	return sql.Open("sqlite", uri.String())
}

// Close releases both connections even if one close fails. It is idempotent.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var keyErr, certErr error
	if s.key != nil {
		keyErr = s.key.Close()
	}
	if s.cert != nil {
		certErr = s.cert.Close()
	}
	return errors.Join(keyErr, certErr)
}

// Columns returns a caller-owned copy of the recognized on-disk columns.
func (s *Store) Columns() []string {
	return append([]string(nil), s.columns...)
}

func (s *Store) target(area Area) (*sql.DB, string, error) {
	switch area {
	case Public:
		return s.cert, "nssPublic", nil
	case Private:
		return s.key, "nssPrivate", nil
	default:
		return nil, "", ErrInvalid
	}
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func validColumn(name string) bool {
	if len(name) < 2 || len(name) > 9 || name[0] != 'a' {
		return false
	}
	for _, c := range name[1:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return errors.Join(database.ErrNotFound, err)
	}
	return err
}
