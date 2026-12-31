// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"io"
	"reflect"
	"strings"

	"github.com/smallstep/nosql/database"
)

// Only enabled adapters populate these private tables during package init.
// Handle checks require exact concrete types, including through wrappers.
type driverOperations struct {
	newDB     func() database.DB
	flat      func(string, database.FlatKeyspaceOptions) (database.AtomicStore, error)
	snapshot  func(context.Context, string, database.SnapshotLimits) (database.SnapshotRows, error)
	copyFiles func(context.Context, string, string, database.ClosedFileLimits, io.Writer) error
}

var compiledDrivers = map[string]driverOperations{}
var compiledHandles = map[reflect.Type]bool{}

func registerDriver(name string, d driverOperations) {
	compiledDrivers[name] = d
	compiledHandles[reflect.TypeOf(d.newDB())] = true
}

func compiledDriver(name string) driverOperations {
	name = strings.ToLower(name)
	if name == BadgerDriver {
		name = BadgerV1Driver
	}
	return compiledDrivers[name]
}
