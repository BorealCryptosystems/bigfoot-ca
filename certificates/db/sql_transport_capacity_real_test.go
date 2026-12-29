// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"os"
	"testing"

	"github.com/smallstep/nosql/testutil"
)

// The fixture supplies distinct DSNs with client packet limits just below and
// at 2*4096+4096. All physical connections remain owned by nosql.
func TestACMESQLTransportPacketBoundary(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, test := range []struct {
		name, variable string
		accepted       bool
	}{
		{"below", "BIGFOOT_SQL_TEST_MYSQL_PACKET_LOW_DSN", false},
		{"exact", "BIGFOOT_SQL_TEST_MYSQL_PACKET_EXACT_DSN", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dsn := os.Getenv(test.variable)
			if dsn == "" {
				t.Skip("isolated packet-boundary fixture required")
			}
			store, err := OpenForRole(&Config{Type: "mysql", DataSource: dsn, Database: "proofs", MaxOpenConns: 1})
			if err != nil {
				t.Fatal("isolated service store unavailable")
			}
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			if !store.SQLSchemaValidationOnly() {
				t.Fatal("service handle permits schema creation")
			}
			if err := store.VerifyACMESQLTransportCapacity(4096); (err == nil) != test.accepted {
				t.Fatal("ACME consumer packet boundary", test.accepted, err)
			}
			for _, invalid := range []int{0, -1, (4 << 20) + 1} {
				if err := store.VerifyACMESQLTransportCapacity(invalid); err == nil {
					t.Fatal("invalid capacity admitted")
				}
			}
		})
	}
}
