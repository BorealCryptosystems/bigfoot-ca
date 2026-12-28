// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package snapshot

import (
	"context"
	"errors"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestCollectorRejectsIncomplete(t *testing.T) {
	limits := database.SnapshotLimits{
		MaxRows:  10,
		MaxBytes: 100,
	}
	collector, err := New(t.Context(), limits)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := collector.Finish(); !errors.Is(err, database.ErrInvalidSnapshot) || rows != nil {
		t.Fatal("empty inventory accepted")
	}
	if err := collector.Append([]byte("table"), []byte("key"), []byte("value")); err != nil {
		t.Fatal(err)
	}
	if rows, err := collector.Finish(); !errors.Is(err, database.ErrInvalidSnapshot) || rows != nil {
		t.Fatal("missing marker accepted")
	}
	if err := collector.Append([]byte("table"), []byte("key"), []byte("other")); !errors.Is(err, database.ErrInvalidSnapshot) {
		t.Fatal("duplicate key accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	collector, err = New(ctx, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := collector.Append([]byte("table"), nil, nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := collector.Append([]byte("table"), []byte("key"), nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if rows, err := collector.Finish(); !errors.Is(err, context.Canceled) || rows != nil {
		t.Fatal("canceled snapshot returned")
	}
}
