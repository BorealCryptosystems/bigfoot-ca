//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"strings"
	"testing"
)

func TestSQLValueTypeCapacity(t *testing.T) {
	for _, scenario := range []struct {
		columnType string
		want       int
	}{
		{"BLOB", maxBlobBytes},
		{"MEDIUMBLOB", maxMediumBlobBytes},
		{"longblob", int(^uint(0) >> 1)},
		{"varchar(255)", 0},
		{"blob(65535)", 0},
		{"", 0},
	} {
		if got := sqlValueTypeCapacity(scenario.columnType); got != scenario.want {
			t.Errorf("%q: got %d, want %d", scenario.columnType,
				got, scenario.want)
		}
	}
	if sqlValueTypeCapacity("BLOB") >= 2<<20 {
		t.Fatal("legacy BLOB incorrectly accepted a 2 MiB intent")
	}
	if sqlValueTypeCapacity("MEDIUMBLOB") < 4<<20 {
		t.Fatal("MEDIUMBLOB did not cover the required 4 MiB value")
	}
}

func TestValidCapacityTable(t *testing.T) {
	for _, table := range []string{"acme_certs", "x509_certs", "acme_classic_finalization_result"} {
		if !validCapacityTable([]byte(table)) {
			t.Fatalf("expected table was refused: %q", table)
		}
	}
	for _, table := range []string{"", "x;DROP TABLE y", "a/b", "a`b", strings.Repeat("a", 256)} {
		if validCapacityTable([]byte(table)) {
			t.Fatalf("unsafe table was accepted: %q", table)
		}
	}
}
