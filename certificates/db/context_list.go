// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// ListContext forwards the full-list capability without dropping cancellation.
// It retains List's memory cost; bounded consumers must use ListPageContext.
func (db *DB) ListContext(ctx context.Context, bucket []byte) ([]*database.Entry, error) {
	if err := database.ValidateContextList(ctx); err != nil {
		return nil, err
	}
	if db == nil || db.DB == nil {
		return nil, errors.New("list store is unavailable")
	}
	return database.ReadListContext(ctx, db.DB, bucket)
}
