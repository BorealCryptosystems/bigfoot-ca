// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"reflect"

	"github.com/smallstep/nosql/database"
)

// ErrDriverBinding means the opened handle does not match an available
// configured driver. It never contains a connection string.
var ErrDriverBinding = errors.New("nosql: configured driver does not match handle")

// ValidateDriverHandle checks the compiled driver type under declared wrappers,
// using the same bounded resolution as ValidateDistinctSameDriverHandles.
// It neither verifies target identity nor acquires ownership or performs I/O.
func ValidateDriverHandle(driver string, store database.DB) error {
	expected, err := newDriver(driver)
	if err != nil || database.ScopeOf(expected) == database.UnavailableTransactions {
		return ErrDriverBinding
	}
	actual, err := driverHandle(store)
	if err != nil || actual.Type() != reflect.TypeOf(expected) {
		return ErrDriverBinding
	}
	return nil
}
