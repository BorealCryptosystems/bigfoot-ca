//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestTransactionAbortClassification(t *testing.T) {
	for _, code := range []string{"40001", "40P01"} {
		if !transactionAborted(errors.Join(errors.New("wrapped"), &pgconn.PgError{Code: code})) {
			t.Fatal("confirmed abort unrecognized", code)
		}
	}
	for _, err := range []error{nil, io.EOF, context.Canceled, context.DeadlineExceeded,
		&pgconn.PgError{Code: "23505"}, &pgconn.PgError{Code: "08006"}, &pgconn.PgError{Code: "57014"}} {
		if transactionAborted(err) {
			t.Fatal("non-abort classified as safe to recompute")
		}
	}
}
