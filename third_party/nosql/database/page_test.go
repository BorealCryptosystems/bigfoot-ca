// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"bytes"
	"testing"
)

func TestValidateListPageValueAndAggregateBounds(t *testing.T) {
	for _, test := range []struct {
		name      string
		cursor    []byte
		entries   int
		valueSize int
		wantError bool
	}{
		{name: "order migration at budget", entries: 8, valueSize: 4 << 20},
		{name: "EAB migration at budget", entries: 32, valueSize: 1 << 20},
		{name: "many small values", entries: MaxListPageEntries, valueSize: 1},
		{name: "order migration above budget", entries: 9, valueSize: 4 << 20, wantError: true},
		{name: "EAB migration above budget", entries: 33, valueSize: 1 << 20, wantError: true},
		{name: "value above bound", entries: 1, valueSize: MaxListPageValueBytes + 1, wantError: true},
		{name: "too many entries", entries: MaxListPageEntries + 1, valueSize: 1, wantError: true},
		{name: "long cursor", cursor: bytes.Repeat([]byte("x"), 256), entries: 1, valueSize: 1, wantError: true},
		{name: "zero entries", entries: 0, valueSize: 1, wantError: true},
		{name: "zero value size", entries: 1, valueSize: 0, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateListPage(test.cursor, test.entries, test.valueSize)
			if (err != nil) != test.wantError {
				t.Fatalf("ValidateListPage(%d, %d) error = %v, wantError %v",
					test.entries, test.valueSize, err, test.wantError)
			}
		})
	}
}
