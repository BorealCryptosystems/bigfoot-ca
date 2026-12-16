// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
)

// BenchmarkMTCLifecycleReplaySaturation measures the full-table read on a
// rejected new intent. It includes real storage, JSON decoding, and the
// order lookup; it is not a target latency or a production load test.
func BenchmarkMTCLifecycleReplaySaturation(b *testing.B) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, capacity := range []int{64, 256} {
			b.Run(fmt.Sprintf("%s/%d", driver, capacity), func(b *testing.B) {
				store, err := nosql.New(driver,
					filepath.Join(b.TempDir(), "acme.db"))
				if err != nil {
					b.Fatal(err)
				}
				defer store.Close()
				db, err := New(store)
				if err != nil {
					b.Fatal(err)
				}
				if err := db.SetMTCLifecycleReplayLimit(capacity); err != nil {
					b.Fatal(err)
				}
				binding, lifecycle := mtcLifecycleTestBinding()
				ctx := context.Background()
				expiry := time.Now().Add(time.Hour)
				for i := 0; i < capacity; i++ {
					order := mtcLifecycleTestOrder(b, db)
					jti := sha256.Sum256([]byte(fmt.Sprintf("replay-%d", i)))
					if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
						"account", "provisioner", binding, lifecycle,
						base64.RawURLEncoding.EncodeToString(jti[:]), expiry); err != nil {
						b.Fatal(err)
					}
				}
				order := mtcLifecycleTestOrder(b, db)
				jti := sha256.Sum256([]byte("saturated-proof"))
				identifier := base64.RawURLEncoding.EncodeToString(jti[:])
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
						"account", "provisioner", binding, lifecycle,
						identifier, expiry); err == nil {
						b.Fatal("saturated store accepted an extra identifier")
					}
				}
			})
		}
	}
}
