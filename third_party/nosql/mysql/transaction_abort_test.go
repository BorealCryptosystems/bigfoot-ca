//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"errors"
	"io"
	"testing"

	driver "github.com/go-sql-driver/mysql"
)

func TestTransactionAbortClassification(t *testing.T) {
	if !transactionAborted(errors.Join(errors.New("wrapped"), &driver.MySQLError{Number: 1213})) {
		t.Fatal("confirmed deadlock unrecognized")
	}
	for _, err := range []error{nil, io.EOF, context.Canceled, context.DeadlineExceeded,
		&driver.MySQLError{Number: 1205}, &driver.MySQLError{Number: 1062}, &driver.MySQLError{Number: 2006}} {
		if transactionAborted(err) {
			t.Fatal("non-abort classified as safe to recompute")
		}
	}
}
