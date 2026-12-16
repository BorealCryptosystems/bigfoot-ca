// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/smallstep/nosql"
)

func BenchmarkBigfootSQLList(b *testing.B) {
	for _, backend := range sqlCASBackends(b) {
		b.Run(backend.name, func(b *testing.B) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				b.Fatal("opening isolated SQL store failed")
			}
			b.Cleanup(func() {
				if err := store.Close(); err != nil {
					b.Error(err)
				}
			})
			var suffix [8]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				b.Fatal(err)
			}
			table := []byte("bigfoot_list_" + hex.EncodeToString(suffix[:]))
			if err := store.CreateTable(table); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := store.DeleteTable(table); err != nil {
					b.Error(err)
				}
			})
			const entries = 1000
			const valueBytes = 1024
			value := bytes.Repeat([]byte{'v'}, valueBytes)
			for i := range entries {
				if err := store.Set(table, []byte(fmt.Sprintf("%04d", i)), value); err != nil {
					b.Fatal(err)
				}
			}
			b.SetBytes(entries * valueBytes)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := store.List(table)
				if err != nil || len(got) != entries {
					b.Fatalf("List returned %d rows: %v", len(got), err)
				}
			}
		})
	}
}
