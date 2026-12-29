// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestFileOpenHookUnsupportedDrivers(t *testing.T) {
	for _, driver := range []string{nosql.BadgerV1Driver, nosql.BadgerV2Driver, nosql.MySQLDriver, nosql.PostgreSQLDriver} {
		t.Run(driver, func(t *testing.T) {
			// Reject before interpreting a location or opening any connection.
			_, err := nosql.New(driver, "\x00", nosql.WithFileOptions(database.FileOptions{
				ReadOnly:     true,
				ExistingOnly: true,
				LockTimeout:  time.Second,
				OpenFile: func(string, int, os.FileMode) (*os.File, error) {
					t.Fatal("unsupported file hook invoked")
					return nil, database.ErrOpNotSupported
				},
			}))
			if !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("unsupported file options were not rejected: %v", err)
			}
		})
	}
}

func TestFileOptionsUnsupportedSharedDrivers(t *testing.T) {
	for _, driver := range []string{nosql.MySQLDriver, nosql.PostgreSQLDriver} {
		t.Run(driver, func(t *testing.T) {
			// Shared drivers still reject even file options without a hook.
			_, err := nosql.New(driver, "\x00", nosql.WithFileOptions(database.FileOptions{
				ReadOnly:     true,
				ExistingOnly: true,
				LockTimeout:  time.Second,
			}))
			if !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("unsupported shared-store file options were not rejected: %v", err)
			}
		})
	}
}
