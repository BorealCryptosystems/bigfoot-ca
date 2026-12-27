//go:build nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"

	"github.com/smallstep/nosql/database"
)

// NewDeleteConflict refuses this PostgreSQL-only fixture when the driver is disabled.
func NewDeleteConflict(context.Context, string, string, string, []byte) (DeleteConflict, error) {
	return nil, database.ErrOpNotSupported
}
