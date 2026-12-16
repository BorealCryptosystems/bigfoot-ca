// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !nomysql

package mysql

import "testing"

func TestQuoteIdentifierEscapesBackticks(t *testing.T) {
	input := "v01`; DROP TABLE other; --"
	want := "`v01``; DROP TABLE other; --`"
	if got := quoteIdentifier(input); got != want {
		t.Fatalf("quoted identifier = %q, want %q", got, want)
	}
}
