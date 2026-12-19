// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"
)

// orderNow uses the server clock for a read-only SQL decision. Time-gated
// mutations must repeat their check inside the transaction after row locks.
func (db *DB) orderNow(ctx context.Context) (time.Time, error) {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, errors.New("ACME order clock is unavailable")
	}
	if !db.sqlShared {
		return clock.Now(), nil
	}
	server, ok := db.db.(database.ServerClock)
	if !ok {
		return time.Time{}, errors.New("ACME SQL server clock is unavailable")
	}
	return server.ServerNow(ctx)
}

// ACMEDecisionNow supplies the shared SQL clock to direct ACME order and
// authorization status checks. Transactional expiry updates recheck time.
func (db *DB) ACMEDecisionNow(ctx context.Context) (time.Time, error) {
	return db.orderNow(ctx)
}
