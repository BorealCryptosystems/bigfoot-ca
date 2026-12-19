// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"strings"
	"testing"
)

func TestEmptyInitName(t *testing.T) {
	for _, name := range []string{
		"acme_keyID_accountID_index",
		"_authority",
		"A0",
	} {
		got, err := emptyInitName([]byte(name))
		if err != nil || got != name {
			t.Errorf("valid table %q: got %q, error %v", name, got, err)
		}
	}
	for _, name := range []string{
		"", "0table", "a;DROP TABLE b", "a\"b", "a.b", "a/b",
		strings.Repeat("a", 64),
	} {
		if _, err := emptyInitName([]byte(name)); err == nil {
			t.Errorf("invalid table %q was accepted", name)
		}
	}
}
