// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestDeleteConflictInputValidation(t *testing.T) {
	for _, test := range []struct {
		name  string
		table string
		key   []byte
		mode  DeleteConflictMode
		valid bool
	}{
		{
			name:  "valid",
			table: "nonces",
			key:   []byte{0, 39, 255},
			mode:  AbortFirstDelete,
			valid: true,
		},
		{
			name:  "persistent",
			table: "records_2",
			key:   []byte("key"),
			mode:  AbortEveryDelete,
			valid: true,
		},
		{
			name:  "invalid-mode",
			table: "nonces",
			key:   []byte("key"),
			mode:  0,
		},
		{
			name: "empty-table",
			key:  []byte("key"),
			mode: AbortFirstDelete,
		},
		{
			name:  "quoted-table",
			table: "nonces; SELECT 1",
			key:   []byte("key"),
			mode:  AbortFirstDelete,
		},
		{
			name:  "numeric-prefix",
			table: "1table",
			key:   []byte("key"),
			mode:  AbortFirstDelete,
		},
		{
			name:  "long-table",
			table: strings.Repeat("a", 64),
			key:   []byte("key"),
			mode:  AbortFirstDelete,
		},
		{
			name:  "empty-key",
			table: "nonces",
			mode:  AbortFirstDelete,
		},
		{
			name:  "long-key",
			table: "nonces",
			key:   make([]byte, 256),
			mode:  AbortFirstDelete,
		},
		{
			name:  "maximum-key",
			table: "nonces",
			key:   make([]byte, 255),
			mode:  AbortFirstDelete,
			valid: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if validDeleteTarget(test.table, test.key, test.mode) != test.valid {
				t.Fatal("unexpected fixture input acceptance")
			}
		})
	}
}

func TestSQLIsolationRefusals(t *testing.T) {
	for _, driver := range []string{"postgresql", "mysql"} {
		for _, dsn := range []string{"", " \t\n"} {
			if _, err := SQLIsolation(t.Context(), driver, dsn); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("implicit fixture connection accepted")
			}
		}
	}

	if _, err := SQLIsolation(nil, "postgresql", ""); !errors.Is(err, ErrInvalidFixture) {
		t.Fatal("nil context accepted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := SQLIsolation(canceled, "postgresql", ""); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not preserved")
	}
	if _, err := SQLIsolation(t.Context(), "unsupported", ""); !errors.Is(err, database.ErrOpNotSupported) {
		t.Fatal("unsupported driver accepted")
	}
}

func TestSQLIsolationConfigured(t *testing.T) {
	for _, backend := range SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			level, err := SQLIsolation(t.Context(), backend.Name, backend.DSN)
			if err != nil {
				t.Fatalf("read actual fixture isolation (%T)", err)
			}
			level = strings.ToLower(strings.ReplaceAll(level, "-", " "))
			switch level {
			case "read uncommitted", "read committed", "repeatable read", "serializable":
			default:
				t.Fatalf("unrecognized session isolation %q", level)
			}
		})
	}
}
