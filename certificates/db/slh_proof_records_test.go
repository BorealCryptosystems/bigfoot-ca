//go:build !nopgx && !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestSLHProofConfiguredRecords(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			prepare, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("cannot open fixture")
			}
			for _, table := range AuthorityTableNames() {
				if err := prepare.CreateTable(table); err != nil {
					t.Fatal(err)
				}
			}
			if backend.name == "mysql" {
				if err := (&DB{DB: prepare}).EnsureMySQLSLHProofCapacity(true); err != nil {
					t.Fatal(err)
				}
			}
			if err := prepare.Close(); err != nil {
				t.Fatal(err)
			}
			open := func() (*DB, SLHProofReplayStore) {
				t.Helper()
				value, err := New(&Config{Type: backend.name, DataSource: backend.dsn, MaxOpenConns: 1})
				if err != nil {
					t.Fatal("cannot open authority store")
				}
				owner := value.(*DB)
				if owner.ACMEAccountKeyRolloverSupported() || owner.ACMEMTCLifecycleSupported() ||
					!owner.ACMEPoPSupported() {
					t.Fatal("shared ACME store bypassed its activation guards")
				}
				t.Cleanup(func() {
					if err := owner.Shutdown(); err != nil {
						t.Error(err)
					}
				})
				enable := owner.EnablePostgreSQLSLHProofCertificateIndex
				if backend.name == "mysql" {
					enable = owner.EnableMySQLSLHProofCertificateIndex
				}
				if _, err := enable(backend.dsn, "foreign"); err == nil {
					t.Fatal("foreign source accepted")
				}
				replay, err := enable(backend.dsn, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := owner.EnableSLHProofHandles(); err != nil {
					t.Fatal(err)
				}
				switch view := replay.(type) {
				case *postgreSQLSLHProofReplayStore:
					if view.records != owner.DB.(database.ConditionalRecords) {
						t.Fatal("foreign proof store")
					}
				case *mySQLSLHProofStore:
					if view.records != owner.DB.(database.ConditionalRecords) {
						t.Fatal("foreign proof store")
					}
				default:
					t.Fatal("missing proof store")
				}
				return owner, replay
			}
			a, left := open()
			b, right := open()
			id := randomPostgreSQLReplayID(t)
			expires := time.Now().Add(time.Minute)
			var wg sync.WaitGroup
			var accepted atomic.Int32
			for i := range 32 {
				wg.Go(func() {
					view := left
					if i%2 != 0 {
						view = right
					}
					ok, err := view.ReserveSLHProof(id, id, id, id, expires)
					if err != nil {
						t.Error(err)
					}
					if ok {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if accepted.Load() != 1 {
				t.Fatal("replay reservation was not unique")
			}
			record := testSLHProofHandleRecord(t)
			handle, err := a.CreateSLHProofHandle(t.Context(), record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.LookupSLHProofHandle(t.Context(), handle, 1); err == nil {
				t.Fatal("unbounded handle read")
			}
			found, err := b.LookupSLHProofHandle(t.Context(), handle, 4096)
			if err != nil || found.AdminID != record.AdminID {
				t.Fatal("handle binding changed")
			}
			accepted.Store(0)
			for i := range 32 {
				wg.Go(func() {
					owner := a
					if i%2 != 0 {
						owner = b
					}
					ok, err := owner.ConsumeSLHProofHandle(t.Context(), handle, record)
					if err != nil {
						t.Error(err)
					}
					if ok {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if accepted.Load() != 1 {
				t.Fatal("handle consumption was not unique")
			}
			leaf := &x509.Certificate{Raw: []byte("public leaf " + id), SerialNumber: big.NewInt(time.Now().UnixNano())}
			if err := a.StoreCertificateChain(nil, leaf, &x509.Certificate{Raw: []byte("issuer")}); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(leaf.Raw)
			resolved, err := b.GetSLHProofCertificate(digest, 4096)
			if err != nil || !bytes.Equal(resolved.LeafDER, leaf.Raw) {
				t.Fatal("issued index was not visible")
			}
			if _, err := b.GetSLHProofCertificate(digest, 1); err == nil {
				t.Fatal("unbounded certificate read")
			}
			if err := a.Set(slhProofCertificatePathTable, digest[:], []byte("malformed path key")); err != nil {
				t.Fatal(err)
			}
			if _, err := b.GetSLHProofCertificate(digest, 4096); err == nil {
				t.Fatal("malformed prefixed key was hidden")
			}
			if err := a.Del(slhProofCertificatePathTable, digest[:]); err != nil {
				t.Fatal(err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := b.GetSLHProofCertificateContext(cancelled, digest, 4096); err == nil {
				t.Fatal("cancelled certificate read")
			}
			if err := left.(interface{ Close() error }).Close(); err != nil {
				t.Fatal(err)
			}
			if ok, err := left.ReserveSLHProof(id, id, id+"new", id, expires); ok || err == nil {
				t.Fatal("closed view accepted operation")
			}
			// Closing the borrowed proof view must not close its owner.
			if _, err := a.Get(slhProofCertificateTable, digest[:]); err != nil {
				t.Fatal("proof view closed authority store")
			}
		})
	}
}
