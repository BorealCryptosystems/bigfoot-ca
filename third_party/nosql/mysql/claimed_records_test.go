//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql/testutil"
)

func TestClaimedRecordsUnavailable(t *testing.T) {
	for _, store := range []*DB{nil, {}} {
		if changed, err := store.InsertClaimedContext(context.Background(), []byte("claims"), []byte("key"), []byte("value")); changed || err == nil {
			t.Fatal("unavailable claim store accepted")
		}
		if changed, err := store.ReplaceClaimedContext(context.Background(), []byte("claims"), []byte("key"), []byte("old"), []byte("new")); changed || err == nil {
			t.Fatal("unavailable claim replacement accepted")
		}
	}
}

func TestClaimedRecordsReadback(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	testutil.ConfigureSQLTLS(t)
	store := new(DB)
	if err := store.Open(dsn); err != nil {
		t.Fatal("cannot open readback fixture")
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error("cannot close readback fixture")
		}
	}()
	table := []byte(fmt.Sprintf("observe_%d", time.Now().UnixNano()))
	if err := store.CreateTable(table); err != nil {
		t.Fatal("cannot create readback table")
	}
	defer func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error("cannot delete readback table")
		}
	}()
	key := []byte("key")
	expected, err := store.encodeClaim([]byte("public-record"))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := store.InsertIfAbsentContext(t.Context(), table, key, expected); !changed || err != nil {
		t.Fatal("real conditional write failed")
	}
	// Exercise the observation boundary after a real durable write. This does
	// not simulate a network outage or certify the database transport.
	writeErr := errors.New("original write outcome unavailable")
	observed, err := store.observeClaimWrite(table, key, expected, false, writeErr)
	if !observed || err != writeErr {
		t.Fatal("observation lost durable bytes or original diagnostic")
	}
	different := bytes.Clone(expected)
	different[len(different)-1] ^= 1
	if observed, err := store.observeClaimWrite(table, key, different, false, writeErr); observed || err != writeErr {
		t.Fatal("foreign write attributed to this claim")
	}
	actual, err := store.GetBoundedContext(t.Context(), table, key, len(expected))
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("observation mutated the stored result")
	}
}
