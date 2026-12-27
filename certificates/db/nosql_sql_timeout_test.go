// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "testing"

func TestBigfootSQLOperationTimeoutConfiguration(t *testing.T) {
	for _, configuration := range []Config{
		{Type: "postgresql", SQLOperationTimeout: "0s"},
		{Type: "mysql", SQLOperationTimeout: "invalid"},
		{Type: "bbolt", SQLOperationTimeout: "1s"},
	} {
		if opened, err := New(&configuration); err == nil {
			if closeErr := opened.Shutdown(); closeErr != nil {
				t.Error(closeErr)
			}
			t.Fatalf("accepted invalid SQL timeout for %s", configuration.Type)
		}
	}
}

func TestBigfootSQLOperationTimeoutConfigurationOpensSQL(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			opened, err := OpenForRole(&Config{
				Type:                backend.name,
				DataSource:          backend.dsn,
				MaxOpenConns:        2,
				SQLOperationTimeout: "2s",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := opened.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			pool, ok := opened.DB.(interface{ MaxOpenConns() int })
			if !ok || pool.MaxOpenConns() != 2 {
				t.Fatal("SQL pool limit was not applied")
			}
		})
	}
}
