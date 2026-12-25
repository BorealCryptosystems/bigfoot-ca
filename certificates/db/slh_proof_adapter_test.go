//go:build !nopgx && !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// The fixture must be a disposable pair of databases. DDL runs on the
// preparation handle only. Both service handles are validation-only.
func TestSQLProofAdapter(t *testing.T) {
	if os.Getenv("BIGFOOT_DISPOSABLE_PROOF_SQL") != "1" {
		t.Skip("requires disposable SQL stores")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			prepare, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening disposable database failed")
			}
			func() {
				defer func() {
					if err := prepare.Close(); err != nil {
						t.Error("closing preparation handle")
					}
				}()
				for _, table := range AuthorityTableNames() {
					if err := prepare.CreateTable(table); err != nil {
						t.Fatalf("preparing table %s: %T", table, err)
					}
				}
				if backend.name == "mysql" {
					owner := &DB{DB: prepare}
					if err := owner.EnsureMySQLSLHProofCapacity(true); err != nil {
						t.Fatal(err)
					}
				} else if err := prepare.(interface{ PrepareProofPathIndex() error }).PrepareProofPathIndex(); err != nil {
					t.Fatal(err)
				}
			}()
			open := func() (*DB, SLHProofReplayStore) {
				t.Helper()
				value, err := New(&Config{
					Type:         backend.name,
					DataSource:   backend.dsn,
					MaxOpenConns: 1,
				})
				if err != nil {
					t.Fatal("opening validation-only store failed")
				}
				store := value.(*DB)
				t.Cleanup(func() {
					if err := store.Shutdown(); err != nil {
						t.Error(err)
					}
				})
				enable := store.EnablePostgreSQLSLHProofCertificateIndex
				if backend.name == "mysql" {
					enable = store.EnableMySQLSLHProofCertificateIndex
				}
				if _, err := enable(backend.dsn, "different"); err == nil {
					t.Fatal("accepted a different authority database")
				}
				if _, err := enable(backend.dsn+"-changed", ""); err == nil {
					t.Fatal("accepted a different data source")
				}
				replay, err := enable(backend.dsn, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := store.EnableSLHProofHandles(); err != nil {
					t.Fatal(err)
				}
				if replay.(*sqlProofStore).records != store.DB.(database.ProofRecords) {
					t.Fatal("proof store did not reuse the configured adapter")
				}
				return store, replay
			}
			a, left := open()
			b, right := open()
			record := testSLHProofHandleRecord(t)
			handle, err := a.CreateSLHProofHandle(t.Context(), record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.LookupSLHProofHandle(t.Context(), handle, 1); err == nil {
				t.Fatal("accepted oversized handle")
			}
			resolved, err := b.LookupSLHProofHandle(t.Context(), handle, 4096)
			if err != nil || resolved.AdminID != record.AdminID {
				t.Fatal("cannot resolve shared handle")
			}
			id := randomSLHReplayField(t)
			expires := time.Now().Add(time.Minute)
			var wg sync.WaitGroup
			var accepted, consumed atomic.Int32
			for i := range 32 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					view, replay := a, left
					if i%2 != 0 {
						view, replay = b, right
					}
					ok, err := replay.ReserveSLHProof(id, id, id, id, expires)
					if err != nil {
						t.Error(err)
					} else if ok {
						accepted.Add(1)
					}
					ok, err = view.ConsumeSLHProofHandle(t.Context(), handle, resolved)
					if err != nil {
						t.Error(err)
					} else if ok {
						consumed.Add(1)
					}
				}()
			}
			wg.Wait()
			if accepted.Load() != 1 || consumed.Load() != 1 {
				t.Fatalf("reservations=%d consumptions=%d", accepted.Load(), consumed.Load())
			}
			if ok, err := right.ReserveSLHProof(id, id, id, id, time.Now().Add(-time.Minute)); err == nil || ok {
				t.Fatal("expired proof accepted")
			}
			leaf := []byte(id)
			for _, issuer := range []string{"issuer A", "issuer B"} {
				if err := a.StorePresentedLocalSLHProofCertificate("test", leaf, [][]byte{[]byte(issuer)}, 1024, 4096, 2); err != nil {
					t.Fatal(err)
				}
			}
			key := sha256.Sum256(leaf)
			if _, err := b.GetSLHProofCertificate(key, int64(len(leaf)+1)); err == nil {
				t.Fatal("aggregate limit bypass")
			}
			result, err := b.GetSLHProofCertificate(key, 4096)
			if err != nil || len(result.Chains) != 2 {
				t.Fatalf("path resolution: %v", err)
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := b.GetSLHProofCertificateContext(canceled, key, 4096); err == nil {
				t.Fatal("cancellation ignored")
			}
			if err := a.Shutdown(); err != nil {
				t.Fatal(err)
			}
			if err := b.Shutdown(); err != nil {
				t.Fatal(err)
			}
			c, third := open()
			if ok, err := third.ReserveSLHProof(id, id, id, id, expires); err != nil || ok {
				t.Fatalf("replay after restart: %v", err)
			}
			if _, err := c.LookupSLHProofHandle(t.Context(), handle, 4096); err == nil {
				t.Fatal("consumed handle readable after restart")
			}
			if err := third.(*sqlProofStore).Close(); err != nil {
				t.Fatal(err)
			}
			if ok, err := third.ReserveSLHProof(id, id, id+"x", id, expires); err == nil || ok {
				t.Fatal("closed proof view still active")
			}
			if err := c.PrepareAuthorityTables(); err != nil {
				t.Fatal("closing borrowed view closed the authority pool")
			}
		})
	}
}
