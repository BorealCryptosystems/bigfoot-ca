//go:build !wasm && !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"github.com/smallstep/nosql/database"
	adapter "github.com/smallstep/nosql/postgresql"
)

func init() {
	registerDriver(PostgreSQLDriver, driverOperations{
		newDB: func() database.DB { return &adapter.DB{} },
	})
}
