// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package worker

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// BenchmarkCheckpointCycle measures durable append and the complete guarded
// checkpoint cycle with real bbolt stores and two ML-DSA-44 signers.
func BenchmarkCheckpointCycle(b *testing.B) {
	dir := b.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		b.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		b.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		b.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		b.Fatal(err)
	}
	capacity := uint64(b.N + 1)
	journal, err := ledger.Open(filepath.Join(dir, "ca-log.db"), origin, capacity)
	if err != nil {
		b.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, capacity)
	if err != nil {
		b.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "ca-view.db"),
		origin, caSigner, localGuard{guardStore})
	if err != nil {
		b.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, capacity, 1)
	if err != nil {
		b.Fatal(err)
	}
	defer replica.Close()
	w, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 1)
	if err != nil {
		b.Fatal(err)
	}
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
		Type: 1, Data: []byte("benchmark entry"),
	})
	if err != nil {
		b.Fatal(err)
	}
	var appendTime time.Duration
	var stepTime time.Duration
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var id [32]byte
		id[0] = byte(i >> 24)
		id[1] = byte(i >> 16)
		id[2] = byte(i >> 8)
		id[3] = byte(i)
		id[31] = 1
		start := time.Now()
		if _, err := journal.Append(id, entry); err != nil {
			b.Fatal(err)
		}
		appendTime += time.Since(start)
		start = time.Now()
		if progressed, err := w.Step(context.Background()); err != nil || !progressed {
			b.Fatalf("cycle %d: %v, %v", i, progressed, err)
		}
		stepTime += time.Since(start)
	}
	b.StopTimer()
	b.ReportMetric(float64(appendTime.Nanoseconds())/float64(b.N), "append-ns/op")
	b.ReportMetric(float64(stepTime.Nanoseconds())/float64(b.N), "checkpoint-ns/op")
}
