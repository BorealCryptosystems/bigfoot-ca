//go:build !wasm && !nobadger && !nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	adapter "github.com/smallstep/nosql/badger/v1"
	"github.com/smallstep/nosql/database"
)

func init() {
	registerDriver(BadgerV1Driver, driverOperations{
		newDB:     func() database.DB { return &adapter.DB{} },
		flat:      adapter.OpenFlatKeyspace,
		snapshot:  adapter.ReadPrivateSnapshot,
		copyFiles: adapter.CopyClosedFiles,
	})
}
