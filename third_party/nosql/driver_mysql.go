//go:build !wasm && !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"github.com/smallstep/nosql/database"
	adapter "github.com/smallstep/nosql/mysql"
)

func init() {
	registerDriver(MySQLDriver, driverOperations{
		newDB: func() database.DB { return &adapter.DB{} },
	})
}
