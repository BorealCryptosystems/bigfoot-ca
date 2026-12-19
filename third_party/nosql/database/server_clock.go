// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"time"
)

// ServerClock reports the SQL server's current UTC time. It is suitable for
// read-only decisions; a mutation that depends on time must check it again
// inside the transaction after acquiring its required locks.
type ServerClock interface {
	ServerNow(context.Context) (time.Time, error)
}
