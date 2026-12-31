// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type localWriter interface {
	database.ContextInitializer
	database.ContextClockedInitializer
	database.ContextUpdater
	database.ContextClockedUpdater
}

func TestContextLocalWriterLifetime(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := nosql.New(driver, filepath.Join(t.TempDir(), "closed.db"))
			if err != nil {
				t.Fatal(err)
			}
			if err = raw.Close(); err != nil {
				t.Fatal(err)
			}
			// Obtain each dynamic driver type through NoSQL, preserving
			// build-tag isolation and the application storage boundary.
			typ := reflect.TypeOf(raw)
			for state, store := range map[string]localWriter{
				"nil":      reflect.Zero(typ).Interface().(localWriter),
				"unopened": reflect.New(typ.Elem()).Interface().(localWriter),
				"closed":   raw.(localWriter),
			} {
				t.Run(state, func(t *testing.T) {
					bucket, key := []byte("authority"), []byte("key")
					check := func(name string, err error) {
						t.Helper()
						if !errors.Is(err, database.ErrTransactionClosed) {
							t.Fatalf("%s returned %v", name, err)
						}
					}
					tx := new(database.Tx)
					tx.CreateTable(bucket)
					tx.Cmp(bucket, key, nil)
					tx.Set(bucket, key, []byte("candidate"))
					check("initialize", store.InitializeContext(t.Context(), tx))
					check("update", store.UpdateContext(t.Context(), &database.Tx{Operations: tx.Operations[1:]}))
					clocked := new(database.Tx)
					clocked.CreateTable(bucket)
					clocked.Cmp(bucket, key, nil)
					now := time.Now()
					clocked.AssertServerTimeWindow(now, now.Add(time.Minute), time.Second)
					clocked.Set(bucket, key, []byte("candidate"))
					check("initialize with clock", store.InitializeWithClockContext(t.Context(), clocked))
					check("update with clock", store.UpdateWithClockContext(t.Context(), &database.Tx{Operations: clocked.Operations[1:]}))
				})
			}
		})
	}
}
