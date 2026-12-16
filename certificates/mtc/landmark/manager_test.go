// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package landmark

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

func TestManagerRequiresOneOwnerAndStopsWithContext(t *testing.T) {
	j, err := ledger.Open(filepath.Join(t.TempDir(), "journal.db"),
		"example.test", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, err := New(j, 0, time.Hour); !errors.Is(err, ErrManager) {
		t.Fatalf("zero cadence accepted: %v", err)
	}
	manager, err := New(j, time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(j, time.Hour, time.Hour); !errors.Is(err, ErrManager) {
		t.Fatalf("second active owner accepted: %v", err)
	}
	if changed, err := manager.Step(time.Now()); err != nil || changed {
		t.Fatalf("empty log allocated landmark: %v, %v", changed, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.Run(ctx, time.Second, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled worker kept running: %v", err)
	}
}
