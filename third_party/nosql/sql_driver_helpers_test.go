// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func sqlCASBackends(t testing.TB) []struct {
	name string
	dsn  string
} {
	t.Helper()
	configured := testutil.SQLBackends(t)
	backends := make([]struct {
		name string
		dsn  string
	}, 0, len(configured))
	for _, backend := range configured {
		backends = append(backends, struct {
			name string
			dsn  string
		}{
			name: backend.Name,
			dsn:  backend.DSN,
		})
	}
	return backends
}

func newSQLCASTable(t *testing.T, first, second database.DB) []byte {
	t.Helper()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	table := []byte("bigfoot_cas_" + hex.EncodeToString(suffix[:]))
	var group sync.WaitGroup
	errors := make(chan error, 2)
	for _, store := range []database.DB{first, second} {
		group.Add(1)
		go func(store database.DB) {
			defer group.Done()
			errors <- store.CreateTable(table)
		}(store)
	}
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatalf("concurrent table creation failed: %v", err)
		}
	}
	t.Cleanup(func() {
		if err := first.DeleteTable(table); err != nil {
			t.Errorf("removing isolated SQL test table: %v", err)
		}
	})
	return table
}
