// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestFixtureDatabaseRefusals(t *testing.T) {
	for _, driver := range []string{"postgresql", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			for _, dsn := range []string{"", " \t\n"} {
				if err := CheckFixtureDatabase(t.Context(), driver, dsn, "expected"); !errors.Is(err, ErrInvalidFixture) {
					t.Fatal("implicit connection accepted")
				}
			}
			if err := CheckFixtureDatabase(t.Context(), driver, "unused", ""); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("empty database expectation accepted")
			}
			if err := CheckFixtureDatabase(nil, driver, "unused", "expected"); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("nil context accepted")
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if err := CheckFixtureDatabase(canceled, driver, "unused", "expected"); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
		})
	}
	if err := CheckFixtureDatabase(t.Context(), "bbolt", "unused", "expected"); !errors.Is(err, database.ErrOpNotSupported) {
		t.Fatal("unsupported database fixture accepted")
	}
}

func TestFixtureDatabaseReal(t *testing.T) {
	expected := os.Getenv("BIGFOOT_FIXTURE_DATABASE")
	if expected == "" {
		t.Skip("expected fixture database is not configured")
	}
	for _, backend := range SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			if err := CheckFixtureDatabase(t.Context(), backend.Name, backend.DSN, expected); err != nil {
				t.Fatalf("actual database expectation refused (%T)", err)
			}
			for _, other := range []string{expected + "_other", expected + "; SELECT 1", expected + "'\x00"} {
				if err := CheckFixtureDatabase(t.Context(), backend.Name, backend.DSN, other); !errors.Is(err, ErrInvalidFixture) {
					t.Fatalf("different database expectation accepted (%T)", err)
				}
			}
			if err := CheckFixtureDatabase(t.Context(), backend.Name, backend.DSN, expected); err != nil {
				t.Fatalf("fixture changed after refused expectations (%T)", err)
			}
		})
	}
}
