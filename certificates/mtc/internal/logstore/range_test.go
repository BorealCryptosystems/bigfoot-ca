// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCLogScopeRange(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows, shared := []byte("log_rows"), []byte("shared_rows")
			owner := openOwner(t, driver, rows, shared)
			for _, number := range []uint16{255, 65535} {
				scope, err := logstore.New(owner, number, [][]byte{rows}, [][]byte{shared})
				require.NoError(t, err)
				for _, key := range []string{"i0", "i1"} {
					require.NoError(t, scope.Set(rows, []byte(key), []byte{1}))
				}
				require.NoError(t, scope.Set(rows, []byte("j0"), bytes.Repeat([]byte{2}, 4096)))
				// The value past the requested interval must never be loaded.
				options := database.RangeOptions{First: []byte("i"), Last: []byte("j"), Limit: 2, MaxValueBytes: 8}
				var got []*database.Entry
				visit := func(entry *database.Entry) error {
					got = append(got, entry)
					return nil
				}
				require.NoError(t, scope.ScanRangeContext(t.Context(), rows, options, visit))
				require.Len(t, got, 2)
				require.Equal(t, []byte("i0"), got[0].Key)
				require.Equal(t, []byte("i1"), got[1].Key)
				require.Equal(t, rows, got[0].Bucket)
				options.First, options.Limit = []byte("i1"), 1
				got = nil
				require.NoError(t, scope.ScanRangeContext(t.Context(), rows, options, visit))
				require.Len(t, got, 1)
				require.Equal(t, []byte("i1"), got[0].Key)
				require.NoError(t, scope.Del(rows, []byte("j0")))
				// A physical neighbor is oversized, including above log 65535.
				neighbor := []byte{1, 1, 0, 'i'}
				if number == 65535 {
					neighbor = []byte{2, 0, 0, 'i'}
				}
				require.NoError(t, owner.Set(rows, neighbor, bytes.Repeat([]byte{3}, 4096)))
				options.Last, options.Limit = nil, 10
				got = nil
				require.NoError(t, scope.ScanRangeContext(t.Context(), rows, options, visit))
				require.Len(t, got, 1)
				require.NoError(t, scope.Set(shared, []byte("i1"), []byte{7}))
				got = nil
				require.NoError(t, scope.ScanRangeContext(t.Context(), shared, options, visit))
				require.Len(t, got, 1)
				require.Equal(t, []byte{7}, got[0].Value)
				stop := errors.New("stop visit")
				require.ErrorIs(t, scope.ScanRangeContext(t.Context(), rows, options,
					func(*database.Entry) error { return stop }), stop)
			}
		})
	}
}

func TestMTCLogScopeRangeRefusals(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			rows := []byte("log_rows")
			owner := openOwner(t, driver, rows)
			scope, err := logstore.New(owner, 1, [][]byte{rows}, nil)
			require.NoError(t, err)
			require.NoError(t, scope.Set(rows, []byte("i"), []byte{1}))
			visit := func(*database.Entry) error {
				t.Fatal("invalid scan reached visitor")
				return nil
			}
			valid := database.RangeOptions{First: []byte("i"), Last: []byte("j"), Limit: 1, MaxValueBytes: 8}
			require.Error(t, scope.ScanRangeContext(nil, rows, valid, visit))
			require.Error(t, scope.ScanRangeContext(t.Context(), rows, valid, nil))
			require.Error(t, scope.ScanRangeContext(t.Context(), []byte("unknown"), valid, visit))
			var absent *logstore.DB
			require.Error(t, absent.ScanRangeContext(t.Context(), rows, valid, visit))
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			require.ErrorIs(t, scope.ScanRangeContext(ctx, rows, valid, visit), context.Canceled)
			for _, field := range []string{"first", "last", "reverse", "limit", "value"} {
				invalid := valid
				switch field {
				case "first":
					invalid.First = bytes.Repeat([]byte{'i'}, 253)
				case "last":
					invalid.Last = bytes.Repeat([]byte{'j'}, 253)
				case "reverse":
					invalid.Last = []byte("h")
				case "limit":
					invalid.Limit = 0
				case "value":
					invalid.MaxValueBytes = 0
				}
				require.Error(t, scope.ScanRangeContext(t.Context(), rows, invalid, visit), field)
			}
		})
	}
}
