// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"strings"
	"testing"

	"github.com/smallstep/nosql"
)

func TestCanonicalDriver(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2", "postgresql", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			name, err := nosql.CanonicalDriver(strings.ToUpper(driver))
			if _, capabilityErr := nosql.DriverScope(driver); capabilityErr != nil {
				if err == nil || name != "" {
					t.Fatal("omitted driver name accepted")
				}
				return
			}
			expected := driver
			if driver == "badger" {
				expected = "badgerv1"
			}
			if err != nil || name != expected {
				t.Fatalf("canonical name %q: %v", name, err)
			}
		})
	}
	for _, driver := range []string{"", "unknown", "postgres", "mysql ", " badger"} {
		if name, err := nosql.CanonicalDriver(driver); err == nil || name != "" {
			t.Fatal("unsupported driver name accepted")
		}
	}
}
