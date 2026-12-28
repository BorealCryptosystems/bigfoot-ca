// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"reflect"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestDriverBinding(t *testing.T) {
	for _, name := range []string{BBoltDriver, BadgerDriver, BadgerV1Driver, BadgerV2Driver, MySQLDriver, PostgreSQLDriver} {
		t.Run(name, func(t *testing.T) {
			store, err := newDriver(name)
			if err != nil {
				t.Fatal(err)
			}
			_, unavailable := DriverScope(name)
			if err := ValidateDriverHandle(name, &handleOwner{store}); (err != nil) != (unavailable != nil) {
				t.Fatal("configured capability mismatch", err)
			}
			var nilOwner *handleOwner
			cycle := &handleOwner{}
			cycle.DB = cycle
			typedNil := reflect.Zero(reflect.TypeOf(store)).Interface().(database.DB)
			for _, invalid := range []database.DB{nil, nilOwner, typedNil, &handleOwner{}, cycle, &opaqueHandleOwner{store}} {
				if !errors.Is(ValidateDriverHandle(name, invalid), ErrDriverBinding) {
					t.Fatal("invalid handle binding accepted")
				}
			}
			if !errors.Is(ValidateDriverHandle("unknown", store), ErrDriverBinding) {
				t.Fatal("unknown driver accepted")
			}
			for _, other := range []string{BBoltDriver, BadgerV2Driver, MySQLDriver, PostgreSQLDriver} {
				canonical, err := CanonicalDriver(name)
				if err != nil || canonical == other {
					continue
				}
				if !errors.Is(ValidateDriverHandle(other, store), ErrDriverBinding) {
					t.Fatal("foreign driver accepted")
				}
			}
		})
	}
}
