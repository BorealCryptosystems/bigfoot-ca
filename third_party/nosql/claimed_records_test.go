// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestClaimedRecordsShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated claim store")
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated claim store")
				}
			}()
			if err := ValidateDriverHandle(backend.Name, &handleOwner{store}); err != nil {
				t.Fatal(err)
			}
			records, ok := store.(database.ClaimedRecords)
			if !ok {
				t.Fatal("claimed records capability absent")
			}
			table := []byte(fmt.Sprintf("claims_%d", time.Now().UnixNano()))
			if err := store.CreateTable(table); err != nil {
				t.Fatal("cannot prepare claim table")
			}
			defer func() {
				if err := store.DeleteTable(table); err != nil {
					t.Error("cannot remove claim table")
				}
			}()
			suffix := 0
			if backend.Name == MySQLDriver {
				suffix = 16
			}
			for _, n := range []int{-1, 0, database.MaxBoundedGetValueBytes + 1} {
				if _, err := records.ClaimValueSize(n); err == nil {
					t.Fatal("invalid claim size accepted")
				}
			}
			for _, n := range []int{1, 40} {
				if size, err := records.ClaimValueSize(n); err != nil || size != n+suffix {
					t.Fatal("claim encoding size changed")
				}
			}
			value := bytes.Repeat([]byte{0x7a}, 40)
			key := []byte("reservation")
			var wg sync.WaitGroup
			var accepted atomic.Int32
			for range 16 {
				wg.Go(func() {
					changed, err := records.InsertClaimedContext(t.Context(), table, key, value)
					if err != nil {
						t.Error("claim insertion failed")
					}
					if changed {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if accepted.Load() != 1 {
				t.Fatal("claim was not unique")
			}
			stored, err := records.GetObservedContext(t.Context(), table, key, 56)
			if err != nil || len(stored) != 40+suffix || !bytes.Equal(stored[:40], value) {
				t.Fatal("reservation format changed")
			}
			exact := []byte(`{"handle":"public-record"}`)
			key = []byte("handle")
			if changed, err := records.InsertObservedContext(t.Context(), table, key, exact); !changed || err != nil {
				t.Fatal("exact record insertion failed")
			}
			stored, err = records.GetObservedContext(t.Context(), table, key, len(exact))
			if err != nil || !bytes.Equal(stored, exact) {
				t.Fatal("JSON record bytes changed")
			}
			accepted.Store(0)
			for range 16 {
				wg.Go(func() {
					changed, err := records.ReplaceClaimedContext(t.Context(), table, key, exact, []byte{1})
					if err != nil {
						t.Error("claim consumption failed")
					}
					if changed {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if accepted.Load() != 1 {
				t.Fatal("consumption was not unique")
			}
			stored, err = records.GetObservedContext(t.Context(), table, key, 17)
			if err != nil || len(stored) != 1+suffix || stored[0] != 1 {
				t.Fatal("consumption format changed")
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			for _, ctx := range []context.Context{nil, cancelled} {
				if changed, err := records.InsertClaimedContext(ctx, table, []byte("cancelled"), value); changed || err == nil || ctx != nil && !errors.Is(err, context.Canceled) {
					t.Fatal("cancelled or absent context accepted")
				}
				if changed, err := records.ReplaceClaimedContext(ctx, table, key, stored, []byte{2}); changed || err == nil {
					t.Fatal("invalid replacement context accepted")
				}
			}
			if changed, err := records.InsertObservedContext(t.Context(), table, key, nil); changed || err == nil {
				t.Fatal("empty exact record accepted")
			}
			if changed, err := records.ReplaceClaimedContext(t.Context(), table, key, []byte{}, []byte{2}); changed || err == nil {
				t.Fatal("empty previous claimed record accepted")
			}
			if changed, err := records.InsertClaimedContext(t.Context(), []byte("invalid;table"), key, value); changed || err == nil {
				t.Fatal("invalid table accepted")
			}
			if _, err := records.GetObservedContext(t.Context(), table, key, 0); err == nil {
				t.Fatal("unbounded read accepted")
			}
		})
	}
}
