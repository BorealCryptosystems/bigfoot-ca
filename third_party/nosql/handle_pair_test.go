// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type handleOwner struct{ database.DB }

func (o *handleOwner) NoSQLDB() database.DB { return o.DB }

type otherHandleOwner struct{ *handleOwner }
type opaqueHandleOwner struct{ database.DB }

func TestHandlePairLocal(t *testing.T) {
	var stores []database.DB
	for _, driver := range []string{BBoltDriver, BadgerV1Driver, BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			if _, err := DriverScope(driver); err != nil {
				// The omitted build is checked as a refusal, not as an opened store.
				return
			}
			var pair [2]database.DB
			for i := range pair {
				store, err := New(driver, filepath.Join(t.TempDir(), "store.db"))
				if err != nil {
					t.Fatal(err)
				}
				pair[i] = store
				defer func() {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				}()
			}
			exerciseHandlePair(t, pair[0], pair[1])
			// Handle comparison is metadata only; prior handles may be closed.
			for _, other := range stores {
				if err := ValidateDistinctSameDriverHandles(&handleOwner{other}, &handleOwner{pair[0]}); !errors.Is(err, ErrInvalidHandlePair) {
					t.Fatal("different drivers accepted under identical wrappers")
				}
			}
			stores = append(stores, pair[0])
		})
	}
}

func exerciseHandlePair(t *testing.T, first, second database.DB) {
	t.Helper()
	for name, pair := range map[string][2]database.DB{
		"bare":              {first, second},
		"same-wrapper":      {&handleOwner{first}, &handleOwner{second}},
		"different-wrapper": {&handleOwner{first}, &otherHandleOwner{&handleOwner{second}}},
		"bare-wrapped":      {first, &handleOwner{second}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateDistinctSameDriverHandles(pair[0], pair[1]); err != nil {
				t.Fatal(err)
			}
		})
	}
	var nilOwner *handleOwner
	cycle := &handleOwner{}
	cycle.DB = cycle
	typedNil := reflect.Zero(reflect.TypeOf(first)).Interface().(database.DB)
	for name, invalid := range map[string]database.DB{
		"same-handle": first, "hidden-same-handle": &handleOwner{first},
		"nil": nil, "typed-nil-owner": nilOwner, "typed-nil-driver": typedNil,
		"nil-child": &handleOwner{}, "cycle": cycle, "opaque": &opaqueHandleOwner{second},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateDistinctSameDriverHandles(first, invalid); !errors.Is(err, ErrInvalidHandlePair) {
				t.Fatalf("invalid pair accepted: %v", err)
			}
		})
	}
	wrapped := second
	for i := 0; i < maxHandleWrappers; i++ {
		wrapped = &handleOwner{wrapped}
	}
	if err := ValidateDistinctSameDriverHandles(first, wrapped); err != nil {
		t.Fatal("documented wrapper boundary refused", err)
	}
	if err := ValidateDistinctSameDriverHandles(first, &handleOwner{wrapped}); !errors.Is(err, ErrInvalidHandlePair) {
		t.Fatal("wrapper boundary exceeded", err)
	}
}

func TestHandlePairCompiledDrivers(t *testing.T) {
	for _, name := range []string{BBoltDriver, BadgerV1Driver, BadgerV2Driver, MySQLDriver, PostgreSQLDriver} {
		t.Run(name, func(t *testing.T) {
			first, err := newDriver(name)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newDriver(name)
			if err != nil {
				t.Fatal(err)
			}
			_, unavailable := DriverScope(name)
			err = ValidateDistinctSameDriverHandles(first, second)
			if (err != nil) != (unavailable != nil) {
				t.Fatal("compiled capability mismatch", err)
			}
		})
	}
}

func TestHandlePairShared(t *testing.T) {
	var previous database.DB
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			var pair [2]database.DB
			for i := range pair {
				store, err := New(backend.Name, backend.DSN)
				if err != nil {
					t.Fatal("cannot open isolated shared store")
				}
				pair[i] = store
				defer func() {
					if err := store.Close(); err != nil {
						t.Error("cannot close isolated shared store")
					}
				}()
			}
			// These are intentionally two handles to one target: passing this
			// check must never be presented as proof of separate restoration domains.
			exerciseHandlePair(t, pair[0], pair[1])
			if previous != nil && ValidateDistinctSameDriverHandles(previous, pair[0]) == nil {
				t.Fatal("different shared drivers accepted")
			}
			previous = pair[0]
		})
	}
}
