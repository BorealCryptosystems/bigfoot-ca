//go:build !wasm && !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	adapter "github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

func init() {
	registerDriver(BBoltDriver, driverOperations{
		newDB:     func() database.DB { return &adapter.DB{} },
		snapshot:  adapter.ReadPrivateSnapshot,
		copyFiles: adapter.CopyClosedFiles,
	})
}
