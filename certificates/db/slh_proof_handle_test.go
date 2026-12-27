// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
)

func testSLHProofHandleRecord(t *testing.T) SLHProofHandleRecord {
	t.Helper()
	return SLHProofHandleRecord{
		AuthorityID: randomSLHReplayField(t),
		LeafThumb:   sha256.Sum256([]byte(randomSLHReplayField(t))),
		AdminID:     randomSLHReplayField(t),
		Method:      "GET", Route: "admin:get:/admins/{id}",
		Parameters: map[string]string{
			"path:id": randomSLHReplayField(t),
			"query":   "",
		},
		RequestSHA256: sha256.Sum256(nil),
		Expires:       time.Now().Add(2 * time.Minute).Unix(),
	}
}

func TestSLHProofHandleLocalAtomicAndPersistent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "handles")
			if driver == "bbolt" {
				path += ".db"
			}
			configuration := &Config{Type: driver, DataSource: path}
			opened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			store := opened.(*DB)
			if _, err := store.List(slhProofHandleTable); !database.IsErrNotFound(err) {
				t.Fatalf("handle table created before activation: %v", err)
			}
			closed := false
			t.Cleanup(func() {
				if !closed {
					if err := store.Shutdown(); err != nil {
						t.Error(err)
					}
				}
			})
			if err := store.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			if err := store.EnableSLHProofHandles(); err != nil {
				t.Fatal(err)
			}
			if err := store.EnableSLHProofHandles(); err == nil {
				t.Fatal("duplicate enable accepted")
			}
			record := testSLHProofHandleRecord(t)
			handle, err := store.CreateSLHProofHandle(context.Background(), record)
			if err != nil || handle == "" {
				t.Fatalf("create failed: %v", err)
			}
			entries, err := store.List(slhProofHandleTable)
			if err != nil || len(entries) != 1 ||
				bytes.Contains(entries[0].Value, []byte(handle)) {
				t.Fatalf("handle secret persisted: %v", err)
			}
			looked, err := store.LookupSLHProofHandle(context.Background(),
				handle, 4096)
			if err != nil || looked.AdminID != record.AdminID {
				t.Fatalf("lookup failed: %v", err)
			}
			if _, err := store.LookupSLHProofHandle(context.Background(),
				handle, 1); err == nil {
				t.Fatal("oversized record accepted")
			}
			const count = 32
			var accepted atomic.Int32
			var refused atomic.Int32
			var failed atomic.Int32
			var workers sync.WaitGroup
			for range count {
				workers.Add(1)
				go func() {
					defer workers.Done()
					ok, err := store.ConsumeSLHProofHandle(context.Background(),
						handle, looked)
					if err != nil {
						failed.Add(1)
					} else if ok {
						accepted.Add(1)
					} else {
						refused.Add(1)
					}
				}()
			}
			workers.Wait()
			if accepted.Load() != 1 || refused.Load() != count-1 ||
				failed.Load() != 0 {
				t.Fatalf("handle race accepted=%d refused=%d failed=%d",
					accepted.Load(), refused.Load(), failed.Load())
			}
			if _, err := store.LookupSLHProofHandle(context.Background(),
				handle, 4096); err == nil {
				t.Fatal("consumed handle resolved")
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			closed = true
			reopened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			again := reopened.(*DB)
			if err := again.EnableSLHProofCertificateIndex(); err != nil {
				t.Fatal(err)
			}
			if err := again.EnableSLHProofHandles(); err != nil {
				t.Fatal(err)
			}
			if _, err := again.LookupSLHProofHandle(context.Background(),
				handle, 4096); err == nil {
				t.Fatal("consumed handle resolved after restart")
			}
		})
	}
}

func TestSLHProofHandleRejectsInvalidAndSubstitutedState(t *testing.T) {
	opened, err := New(&Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "handles.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := opened.(*DB)
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	if err := store.EnableSLHProofCertificateIndex(); err != nil {
		t.Fatal(err)
	}
	if err := store.EnableSLHProofHandles(); err != nil {
		t.Fatal(err)
	}
	record := testSLHProofHandleRecord(t)
	expired := record
	expired.Expires = time.Now().Add(-time.Minute).Unix()
	if handle, err := store.CreateSLHProofHandle(context.Background(),
		expired); err == nil || handle != "" {
		t.Fatal("expired handle was created")
	}
	handle, err := store.CreateSLHProofHandle(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LookupSLHProofHandle(context.Background(),
		"short", 4096); err == nil {
		t.Fatal("malformed bearer resolved")
	}
	changed := record
	changed.AdminID = randomSLHReplayField(t)
	if accepted, err := store.ConsumeSLHProofHandle(context.Background(),
		handle, changed); err != nil || accepted {
		t.Fatalf("changed identity consumed the handle: %v", err)
	}
	if _, err := store.LookupSLHProofHandle(context.Background(),
		handle, 4096); err != nil {
		t.Fatal("substitution consumed the original handle")
	}
}
