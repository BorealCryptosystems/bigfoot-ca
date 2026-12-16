// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package worker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestRunStopsWithContextAndReportsBlockedGuard(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := ledger.Open(filepath.Join(dir, "journal.db"), origin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, localGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	w, err := New(journal, view, localGuard{guardStore}, localMirror{replica},
		caSigner.Public(), mirrorSigner.Public(), 1)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
		Type: 1, Data: []byte("supervised"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var requestID [32]byte
	requestID[0] = 1
	if _, err := journal.Append(requestID, entry); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- w.Run(ctx, 10*time.Millisecond, 1) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			t.Fatalf("worker stopped before publication: %v", err)
		case <-deadline.C:
			t.Fatal("worker did not publish before supervision deadline")
		case <-ticker.C:
			state, err := journal.Published()
			if err != nil {
				t.Fatal(err)
			}
			if state.Size == 1 {
				cancel()
				goto stopped
			}
		}
	}
stopped:
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("worker shutdown: %v", err)
		}
	case <-deadline.C:
		t.Fatal("worker did not stop after cancellation")
	}
	if err := guardStore.Close(); err != nil {
		t.Fatal(err)
	}
	err = w.Run(context.Background(), 10*time.Millisecond, 0)
	if err == nil || !strings.Contains(err.Error(), "worker blocked after 1 failures") {
		t.Fatalf("missing blocked diagnostic: %v", err)
	}
}
