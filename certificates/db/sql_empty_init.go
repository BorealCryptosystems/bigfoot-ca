// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// OpenEmptyAuthorityInit acquires a dedicated initialization session from a
// SQL store opened with OpenForRole. The target database must already exist.
func (db *DB) OpenEmptyAuthorityInit(ctx context.Context) (database.EmptyAuthorityInit, error) {
	if db == nil || db.DB == nil || !db.sqlSchemaValidationOnly {
		return nil, errors.New("empty authority initialization requires a SQL role-check store")
	}
	opener, ok := db.DB.(interface {
		OpenEmptyAuthorityInit(context.Context) (database.EmptyAuthorityInit, error)
	})
	if !ok {
		return nil, errors.New("SQL driver does not support pinned empty authority initialization")
	}
	return opener.OpenEmptyAuthorityInit(ctx)
}
