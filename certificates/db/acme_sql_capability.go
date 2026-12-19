// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"
)

// ACMETransactionalSQL preserves the underlying driver's shared transaction
// capability through the authority wrapper, including offline initialization
// handles whose schema-validation-only flag is intentionally false.
func (db *DB) ACMETransactionalSQL() bool {
	if db == nil || db.DB == nil {
		return false
	}
	capability, ok := db.DB.(interface{ ACMETransactionalSQL() bool })
	return ok && capability.ACMETransactionalSQL()
}

// ServerNow preserves the SQL clock capability through the authority wrapper.
func (db *DB) ServerNow(ctx context.Context) (time.Time, error) {
	if db == nil || db.DB == nil || !db.ACMETransactionalSQL() {
		return time.Time{}, errors.New("ACME SQL server clock is unavailable")
	}
	server, ok := db.DB.(database.ServerClock)
	if !ok {
		return time.Time{}, errors.New("ACME SQL server clock is unavailable")
	}
	return server.ServerNow(ctx)
}
