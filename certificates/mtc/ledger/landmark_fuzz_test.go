// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"testing"
	"time"
)

func FuzzParseActiveLandmarks(f *testing.F) {
	f.Add([]byte("0\n0 0\n"))
	f.Add([]byte("2\n3 1800007200\n2 1800003600\n0 0\n"))
	f.Add([]byte("1\n2 1800007200\n0 0"))
	f.Add([]byte("1\n2 1800007200\n2 0\n"))
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, data []byte) {
		latest, items, err := ParseActiveLandmarks(data, now,
			4096, 32)
		if err != nil {
			return
		}
		canonical, err := MarshalActiveLandmarks(latest, items, now)
		if err != nil || string(canonical) != string(data) {
			t.Fatalf("noncanonical accepted: %q, %v", data, err)
		}
	})
}
