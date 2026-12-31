//go:build !wasm && !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	adapter "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/database"
)

func init() {
	registerDriver(BadgerV2Driver, driverOperations{
		newDB:     func() database.DB { return &adapter.DB{} },
		flat:      adapter.OpenFlatKeyspace,
		snapshot:  adapter.ReadPrivateSnapshot,
		copyFiles: adapter.CopyClosedFiles,
	})
}
