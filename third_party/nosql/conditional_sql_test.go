//go:build !nopgx && !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestConditionalRecordsSQL(t *testing.T) {
	for _, engine := range []string{"postgresql", "mysql"} {
		t.Run(engine, func(t *testing.T) {
			env := "BIGFOOT_SQL_TEST_POSTGRES_DSN"
			if engine == "mysql" {
				env = "BIGFOOT_SQL_TEST_MYSQL_DSN"
			}
			source := os.Getenv(env)
			if source == "" {
				t.Skip("isolated SQL fixture is absent")
			}
			if engine == "mysql" {
				pem, err := os.ReadFile(os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE"))
				if err != nil {
					t.Fatal("TLS fixture is absent")
				}
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(pem) {
					t.Fatal("invalid TLS fixture")
				}
				err = mysqlDriver.RegisterTLSConfig("bigfoot-v01-verified", &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12})
				if err != nil {
					t.Fatal("cannot configure verified TLS")
				}
			}
			owner, err := nosql.New(engine, source)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := owner.Close(); err != nil {
					t.Error(err)
				}
			})
			records, ok := owner.(database.ConditionalRecords)
			if !ok {
				t.Fatal("conditional operations missing")
			}
			owner.(interface{ SetMaxOpenConns(int) }).SetMaxOpenConns(1)
			nonce := make([]byte, 8)
			if _, err := rand.Read(nonce); err != nil {
				t.Fatal(err)
			}
			table := []byte("records_" + hex.EncodeToString(nonce))
			if err := owner.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := owner.DeleteTable(table); err != nil {
					t.Error(err)
				}
			})
			capacity, ok := owner.(database.ValueCapacity)
			if !ok {
				t.Fatal("value capacity missing")
			}
			if err := capacity.EnsureValueCapacity(table, 1<<20, true); err != nil {
				t.Fatal(err)
			}
			if err := capacity.EnsureValueCapacity(table, 1<<20, false); err != nil {
				t.Fatal(err)
			}
			if err := capacity.VerifyValueTransportCapacity(1 << 20); err != nil {
				t.Fatal(err)
			}
			if err := capacity.EnsureValueCapacity(table, 0, false); err == nil {
				t.Fatal("invalid capacity accepted")
			}
			if err := capacity.VerifyValueTransportCapacity(0); err == nil {
				t.Fatal("invalid transport bound accepted")
			}
			ctx := t.Context()
			var accepted atomic.Int32
			var wg sync.WaitGroup
			for range 32 {
				wg.Go(func() {
					ok, err := records.InsertIfAbsentContext(ctx, table, []byte{1}, []byte("original"))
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
				t.Fatal("conditional insertion was not unique")
			}
			if ok, err := records.ReplaceIfEqualContext(ctx, table, []byte{1}, []byte("foreign"), []byte("replacement")); err != nil || ok {
				t.Fatal("foreign replacement was accepted")
			}
			accepted.Store(0)
			for range 32 {
				wg.Go(func() {
					ok, err := records.ReplaceIfEqualContext(ctx, table, []byte{1}, []byte("original"), []byte("replacement"))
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
				t.Fatal("conditional replacement was not unique")
			}
			value, err := records.GetBoundedContext(ctx, table, []byte{1}, 32)
			if err != nil || !bytes.Equal(value, []byte("replacement")) {
				t.Fatal("stored result differs")
			}
			if _, err := records.GetBoundedContext(ctx, table, []byte{1}, 1); err == nil {
				t.Fatal("oversized value accepted")
			}
			if _, err := records.GetBoundedContext(ctx, table, []byte{9}, 32); !database.IsErrNotFound(err) {
				t.Fatal("absence not classified")
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if ok, err := records.InsertIfAbsentContext(cancelled, table, []byte{2}, []byte("x")); ok || !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled write not refused")
			}
			if _, err := owner.Get(table, []byte{2}); !database.IsErrNotFound(err) {
				t.Fatal("cancelled write persisted")
			}
			for _, key := range []byte{0, 2, 255} {
				if _, err := records.InsertIfAbsentContext(ctx, table, []byte{key}, []byte{key}); err != nil {
					t.Fatal(err)
				}
			}
			options := database.RangeOptions{First: []byte{1}, Last: []byte{3}, Limit: 2, MaxValueBytes: 32}
			var keys []byte
			err = records.ScanRangeContext(ctx, table, options, func(entry *database.Entry) error {
				keys = append(keys, entry.Key[0])
				return nil
			})
			if err != nil || !bytes.Equal(keys, []byte{1, 2}) {
				t.Fatal("range leaked or lost rows")
			}
			tail := database.RangeOptions{First: []byte{255}, Limit: 1, MaxValueBytes: 32}
			count := 0
			if err := records.ScanRangeContext(ctx, table, tail, func(e *database.Entry) error { count++; return nil }); err != nil || count != 1 {
				t.Fatal("open upper range failed")
			}
			sentinel := errors.New("visitor stopped")
			if err := records.ScanRangeContext(ctx, table, options, func(*database.Entry) error { return sentinel }); !errors.Is(err, sentinel) {
				t.Fatal("visitor error lost")
			}
			options.MaxValueBytes = 1
			if err := records.ScanRangeContext(ctx, table, options, func(*database.Entry) error { t.Error("oversized row reached visitor"); return nil }); err == nil {
				t.Fatal("oversized scan succeeded")
			}
			options.MaxValueBytes = 32
			// Hold the only connection with a live row iterator. A second operation
			// must obey cancellation while waiting for the pool; no extra pool exists.
			entered, release := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			go func() {
				first := true
				result <- records.ScanRangeContext(ctx, table, options, func(*database.Entry) error {
					if first {
						first = false
						close(entered)
						<-release
					}
					return nil
				})
			}()
			<-entered
			waiting, stop := context.WithTimeout(ctx, 50*time.Millisecond)
			_, waitErr := records.GetBoundedContext(waiting, table, []byte{1}, 32)
			stop()
			close(release)
			if err := <-result; err != nil {
				t.Error(err)
			}
			if !errors.Is(waitErr, context.DeadlineExceeded) {
				t.Fatal("pool wait ignored caller deadline")
			}
		})
	}
}
