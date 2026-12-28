// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nssstore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/smallstep/nosql/database"
)

func fixture(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "NSS #percent%20")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"key4.db", "cert9.db"} {
		file := filepath.Join(dir, name)
		// Setup belongs to this physical-driver test, not to the application.
		conn, err := sql.Open("sqlite", file)
		if err != nil {
			t.Fatal(err)
		}
		statements := []string{"CREATE TABLE nssPublic (id INTEGER UNIQUE, a0 BLOB, a1 BLOB, a80 BLOB)"}
		if name == "key4.db" {
			statements = []string{
				"CREATE TABLE nssPrivate (id INTEGER UNIQUE, a0 BLOB, a1 BLOB, a80 BLOB)",
				"CREATE TABLE metaData (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB)",
				"INSERT INTO metaData VALUES ('password', x'01', x'02')",
			}
		}
		for _, statement := range statements {
			if _, err := conn.Exec(statement); err != nil {
				_ = conn.Close()
				t.Fatal(err)
			}
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(t.Context(), dir, []string{"a0", "a1", "a80"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, dir
}

func TestStoreRoundTrip(t *testing.T) {
	s, dir := fixture(t)
	for _, area := range []Area{Public, Private} {
		record := Record{ID: uint32(area), Attributes: map[string][]byte{"a0": {0, 1, 2}, "a1": []byte("value'\x00;")}}
		metadata := []Metadata{{ID: string(rune('a' + area)), Item1: []byte{3}, Item2: []byte{4}}}
		if err := s.Insert(t.Context(), area, record, metadata); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(t.Context(), area, record.ID)
		if err != nil || !reflect.DeepEqual(got, record) {
			t.Fatal("record round trip failed", err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), dir, []string{"a0", "a1", "a80", "a99"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := reopened.Get(t.Context(), Private, uint32(Private)); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, area := range []Area{Public, Private} {
		if _, err := reopened.Get(t.Context(), area, uint32(area)); !errors.Is(err, database.ErrNotFound) || !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("absence causes not preserved", err)
		}
	}
	ids, err := reopened.MetadataIDs(t.Context())
	if err != nil || !reflect.DeepEqual(ids, []string{"password"}) {
		t.Fatal("password entry not preserved", err)
	}
}

func TestStoreRefusalsAndRollback(t *testing.T) {
	s, _ := fixture(t)
	ctx := t.Context()
	for _, invalid := range []string{"a0; DROP TABLE nssPublic", "id", "a", "a000000000", "a0\x00"} {
		if err := s.Insert(ctx, Public, Record{ID: 1, Attributes: map[string][]byte{invalid: {1}}}, nil); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid attribute accepted")
		}
		if err := s.Read(ctx, Public, Selection{Equal: map[string][]byte{invalid: {1}}}, func(Record) error { return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid predicate accepted")
		}
	}
	if err := s.Delete(ctx, Area(99), 1); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid area accepted")
	}
	if _, err := s.Metadata(nil, "password"); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil context accepted")
	}
	if err := s.Insert(ctx, Private, Record{ID: 1}, []Metadata{{ID: "password"}}); err == nil {
		t.Fatal("metadata conflict accepted")
	}
	if _, err := s.Get(ctx, Private, 1); !errors.Is(err, database.ErrNotFound) {
		t.Fatal("object escaped rolled-back transaction")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, err := range []error{
		s.Insert(canceled, Public, Record{ID: 1}, nil),
		s.Reset(canceled),
		s.Delete(canceled, Public, 1),
		s.DeleteMetadata(canceled, "password"),
	} {
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost", err)
		}
	}
	if _, err := s.Metadata(ctx, "password"); err != nil {
		t.Fatal("canceled operation removed metadata", err)
	}
}

func TestStoreCursorAndClose(t *testing.T) {
	s, _ := fixture(t)
	ctx := t.Context()
	if err := s.Insert(ctx, Public, Record{ID: 1}, nil); err != nil {
		t.Fatal(err)
	}
	stopped := errors.New("stop visitor")
	if err := s.Read(ctx, Public, Selection{}, func(Record) error { return stopped }); !errors.Is(err, stopped) {
		t.Fatal("callback error lost")
	}
	if s.cert.Stats().InUse != 0 {
		t.Fatal("cursor connection leaked")
	}
	if err := s.key.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(ctx); err == nil {
		t.Fatal("closed key store reset falsely succeeded")
	}
	if _, err := s.Get(ctx, Public, 1); err != nil {
		t.Fatal("failed reset changed public object")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.cert.PingContext(ctx); err == nil {
		t.Fatal("second store left open")
	}
}

func TestStoreMalformedAndMissing(t *testing.T) {
	s, dir := fixture(t)
	for _, id := range []any{nil, int64(-1), int64(1) << 32} {
		if _, err := s.cert.Exec("DELETE FROM nssPublic"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.cert.Exec("INSERT INTO nssPublic (id) VALUES (?)", id); err != nil {
			t.Fatal(err)
		}
		if err := s.Read(t.Context(), Public, Selection{}, func(Record) error { return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal("malformed stored ID accepted")
		}
	}
	missing := filepath.Join(dir, "missing")
	if err := os.Mkdir(missing, 0700); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(t.Context(), missing, []string{"a0"}); err == nil {
		_ = opened.Close()
		t.Fatal("absent NSS files created")
	}
	entries, err := os.ReadDir(missing)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed open created storage", err)
	}
	if _, err := Open(t.Context(), dir, []string{"a0;"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid recognized column accepted")
	}
}
