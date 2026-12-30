// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqlatomic

import (
	"time"

	"github.com/smallstep/nosql/database"
)

var _ database.TransactionClock = (*Transaction)(nil)

// ServerNow uses the same connection and cancellation as the callback. The
// statements match the drivers' existing server-clock semantics. A failed
// read prevents the enclosing mutation from committing.
func (t *Transaction) ServerNow() (time.Time, error) {
	if err := t.check(); err != nil {
		return time.Time{}, err
	}
	var now time.Time
	var err error
	if t.dialect.PostgreSQL {
		err = t.native.QueryRowContext(t.ctx, "SELECT clock_timestamp()").Scan(&now)
	} else {
		var micros int64
		err = t.native.QueryRowContext(t.ctx, "SELECT TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', UTC_TIMESTAMP(6))").Scan(&micros)
		if err == nil {
			now = time.UnixMicro(micros)
		}
	}
	if err != nil {
		return time.Time{}, t.failed(err)
	}
	if now.IsZero() {
		return time.Time{}, t.failed(database.ErrInvalidTransaction)
	}
	return now.UTC(), nil
}
