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

func TestFixtureServiceInputValidation(t *testing.T) {
	for _, name := range []string{"ra_service", "mtc_service", "database_2", strings.Repeat("a", 63)} {
		if !fixtureServiceIdentifier(name) {
			t.Fatal("valid fixture identifier rejected")
		}
	}
	for _, name := range []string{"", "1role", "role; SELECT 1", "role'", "role@host", "role-name", strings.Repeat("a", 64)} {
		if fixtureServiceIdentifier(name) {
			t.Fatalf("invalid identifier accepted %q", name)
		}
	}
	for _, principal := range []string{"", "user@host", "user", "user@%@%", "user'@%"} {
		if _, err := fixtureServiceName("mysql", principal); !errors.Is(err, ErrInvalidFixture) {
			t.Fatalf("invalid MySQL principal accepted %q", principal)
		}
	}
	if name, err := fixtureServiceName("mysql", "ra_service@%"); err != nil || name != "ra_service" {
		t.Fatal("valid MySQL principal rejected")
	}
	if _, err := fixtureServiceName("postgresql", "ra_service@%"); !errors.Is(err, ErrInvalidFixture) {
		t.Fatal("MySQL principal accepted for PostgreSQL")
	}
	if _, err := fixtureServiceName("bbolt", "service"); !errors.Is(err, database.ErrOpNotSupported) {
		t.Fatal("unsupported driver accepted")
	}
}

func TestFixtureServiceRefusesImplicitConnection(t *testing.T) {
	for _, driver := range []string{"postgresql", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			principal := "ra_service"
			if driver == "mysql" {
				principal += "@%"
			}
			for _, dsn := range []string{"", " \t\n"} {
				if err := SetFixtureServiceLogin(t.Context(), driver, dsn, principal, true); !errors.Is(err, ErrInvalidFixture) {
					t.Fatal("implicit service connection accepted")
				}
				if err := GrantFixtureServiceData(t.Context(), driver, dsn, "ra_test", principal); !errors.Is(err, ErrInvalidFixture) {
					t.Fatal("implicit grant connection accepted")
				}
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if err := SetFixtureServiceLogin(canceled, driver, "unused", principal, true); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
			if err := GrantFixtureServiceData(canceled, driver, "unused", "ra_test", principal); !errors.Is(err, context.Canceled) {
				t.Fatal("grant cancellation lost")
			}
			if err := SetFixtureServiceLogin(nil, driver, "unused", principal, true); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("nil service context accepted")
			}
			if err := GrantFixtureServiceData(t.Context(), driver, "unused", "invalid;name", principal); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("invalid target reached connection")
			}
		})
	}
}

// TestFixtureServiceRejectsWrongDatabase exercises the database binding on
// real sessions without granting any privilege or changing a service account.
func TestFixtureServiceRejectsWrongDatabase(t *testing.T) {
	for _, backend := range SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			principal := "nonexistent_fixture_service"
			if backend.Name == "mysql" {
				principal += "@%"
			}
			err := GrantFixtureServiceData(t.Context(), backend.Name, backend.DSN, "not_this_fixture", principal)
			if !errors.Is(err, ErrInvalidFixture) {
				t.Fatalf("wrong target was not refused before any grant (%T)", err)
			}
		})
	}
}
