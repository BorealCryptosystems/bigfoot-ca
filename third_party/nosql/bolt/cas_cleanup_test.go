//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
	native "go.etcd.io/bbolt"
)

func TestCmpAndSwapReleasesTransaction(t *testing.T) {
	for _, scenario := range []string{
		"missing-bucket", "empty-key", "oversized-key", "bucket-key", "mismatch",
		"match", "insert", "empty-value-is-not-absent",
	} {
		t.Run(scenario, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.db")
			store := new(DB)
			if err := store.Open(path); err != nil {
				t.Fatal(err)
			}
			closed := false
			defer func() {
				if !closed {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				}
			}()
			table, key := []byte("records"), []byte("key")
			if err := store.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			original := []byte("original")
			if err := store.Set(table, key, original); err != nil {
				t.Fatal(err)
			}
			requestTable, requestKey, old := table, key, original
			expected, expectedValue := original, []byte(nil)
			expectedSwap, expectedError := false, true
			var expectedCause error
			switch scenario {
			case "missing-bucket":
				requestTable = []byte("absent")
			case "empty-key":
				requestKey, old = nil, nil
				expectedCause = native.ErrKeyRequired
			case "oversized-key":
				requestKey, old = bytes.Repeat([]byte("k"), native.MaxKeySize+1), nil
				expectedCause = native.ErrKeyTooLarge
			case "bucket-key":
				if err := store.CreateTable([]byte("records/nested")); err != nil {
					t.Fatal(err)
				}
				requestKey, old = []byte("nested"), nil
				expectedCause = native.ErrIncompatibleValue
			case "mismatch":
				old, expectedValue, expectedError = []byte("other"), original, false
			case "match":
				expected, expectedValue, expectedSwap, expectedError = []byte("replacement"), []byte("replacement"), true, false
			case "insert":
				requestKey, old = []byte("new"), nil
				expectedValue, expectedSwap, expectedError = []byte("replacement"), true, false
			case "empty-value-is-not-absent":
				if err := store.Set(table, key, []byte{}); err != nil {
					t.Fatal(err)
				}
				old, expected, expectedValue, expectedError = nil, []byte{}, []byte{}, false
			}
			value, swapped, err := store.CmpAndSwap(requestTable, requestKey, old, []byte("replacement"))
			if (err != nil) != expectedError || swapped != expectedSwap || !bytes.Equal(value, expectedValue) {
				t.Fatalf("CAS value=%q swapped=%v err=%v", value, swapped, err)
			}
			if expectedError && value != nil {
				t.Fatal("failed CAS returned a value")
			}
			if expectedCause != nil && !errors.Is(err, expectedCause) {
				t.Fatalf("cause lost: %v", err)
			}
			if scenario == "missing-bucket" && !strings.Contains(err.Error(), "failed to get bucket absent") {
				t.Fatalf("missing bucket diagnostic lost: %v", err)
			}
			// These real writes and Close would block if the previous CAS retained its
			// transaction. The test's 300 s supervision is not a performance threshold.
			if err := store.CreateTable([]byte("independent")); err != nil {
				t.Fatal(err)
			}
			if err := store.Set([]byte("independent"), key, []byte("completed")); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			closed = true
			if err := store.Open(path); err != nil {
				t.Fatal(err)
			}
			closed = false
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, expected) {
				t.Fatalf("durable CAS result=%q err=%v", got, err)
			}
			got, err = store.Get([]byte("independent"), key)
			if err != nil || string(got) != "completed" {
				t.Fatalf("independent result=%q err=%v", got, err)
			}
			if scenario == "insert" {
				got, err = store.Get(table, requestKey)
				if err != nil || string(got) != "replacement" {
					t.Fatalf("insert lost: %q %v", got, err)
				}
			}
			if scenario == "missing-bucket" {
				if _, err := store.Get(requestTable, requestKey); !errors.Is(err, database.ErrNotFound) {
					t.Fatalf("failed CAS created table: %v", err)
				}
			}
		})
	}
}

func TestCmpAndSwapClosedStore(t *testing.T) {
	store := new(DB)
	if err := store.Open(filepath.Join(t.TempDir(), "store.db")); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	value, swapped, err := store.CmpAndSwap([]byte("records"), []byte("key"), nil, []byte("new"))
	if !errors.Is(err, native.ErrDatabaseNotOpen) || swapped || value != nil {
		t.Fatalf("closed store refusal: %q %v %v", value, swapped, err)
	}
}

func TestCmpAndSwapConcurrentWinner(t *testing.T) {
	store := transactionStore(t)
	table, key, original := []byte("records"), []byte("key"), []byte("original")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(table, key, original); err != nil {
		t.Fatal(err)
	}
	const requests = 16
	type result struct {
		value   []byte
		swapped bool
		err     error
	}
	results := make(chan result, requests)
	var writers sync.WaitGroup
	for i := 0; i < requests; i++ {
		writers.Go(func() {
			value, swapped, err := store.CmpAndSwap(table, key, original, []byte("winner"))
			results <- result{value: value, swapped: swapped, err: err}
		})
	}
	writers.Wait()
	close(results)
	winners := 0
	for r := range results {
		if r.err != nil || string(r.value) != "winner" {
			t.Fatalf("CAS result: %q %v", r.value, r.err)
		}
		if r.swapped {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("got %d winners, want one", winners)
	}
	if value, err := store.Get(table, key); err != nil || string(value) != "winner" {
		t.Fatalf("winner not durable: %q %v", value, err)
	}
}
