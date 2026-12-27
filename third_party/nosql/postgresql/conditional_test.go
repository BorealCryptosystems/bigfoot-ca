//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"github.com/smallstep/nosql/database"
	"testing"
)

func TestConditionalUnavailable(t *testing.T) {
	for _, store := range []*DB{nil, {}} {
		if ok, err := store.InsertIfAbsentContext(context.Background(), []byte("records"), []byte("key"), []byte("value")); ok || err == nil {
			t.Fatal("unavailable insertion admitted")
		}
		if ok, err := store.ReplaceIfEqualContext(context.Background(), []byte("records"), []byte("key"), []byte("old"), []byte("new")); ok || err == nil {
			t.Fatal("unavailable replacement admitted")
		}
		if _, err := store.GetBoundedContext(context.Background(), []byte("records"), []byte("key"), 64); err == nil {
			t.Fatal("unavailable read admitted")
		}
		options := database.RangeOptions{First: []byte("key"), Limit: 1, MaxValueBytes: 64}
		if err := store.ScanRangeContext(context.Background(), []byte("records"), options, func(*database.Entry) error { t.Error("unavailable visitor called"); return nil }); err == nil {
			t.Fatal("unavailable scan admitted")
		}
	}
}
