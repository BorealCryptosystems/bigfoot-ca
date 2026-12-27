// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "testing"

func TestBigfootSQLPoolLimit(t *testing.T) {
	if _, err := New(&Config{Type: "postgresql", MaxOpenConns: -1}); err == nil {
		t.Fatal("negative SQL pool limit was accepted")
	}
	if _, err := New(&Config{Type: "bbolt", MaxOpenConns: 1}); err == nil {
		t.Fatal("SQL pool limit was accepted for a local backend")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := OpenForRole(&Config{
				Type:         backend.name,
				DataSource:   backend.dsn,
				MaxOpenConns: 2,
			})
			if err != nil {
				t.Fatal("opening SQL store with a pool limit failed")
			}
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			pool, ok := store.DB.(interface{ MaxOpenConns() int })
			if !ok || pool.MaxOpenConns() != 2 {
				t.Fatal("SQL pool did not apply the configured connection limit")
			}
		})
	}
}
