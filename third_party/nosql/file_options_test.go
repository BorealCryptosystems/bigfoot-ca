// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestFileOptionsUnsupportedDrivers(t *testing.T) {
	for _, driver := range []string{nosql.BadgerV1Driver, nosql.BadgerV2Driver, nosql.MySQLDriver, nosql.PostgreSQLDriver} {
		t.Run(driver, func(t *testing.T) {
			// Reject before interpreting a location or opening any connection.
			_, err := nosql.New(driver, "\x00", nosql.WithFileOptions(database.FileOptions{
				ReadOnly:     true,
				ExistingOnly: true,
				LockTimeout:  time.Second,
			}))
			if !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("unsupported file options were not rejected: %v", err)
			}
		})
	}
}
