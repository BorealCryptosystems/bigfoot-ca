// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"testing"
	"time"
)

func TestCheckpointSignatureFreshness(t *testing.T) {
	now := time.Unix(2000, 0)
	cases := []struct {
		name       string
		timestamp  uint64
		age        time.Duration
		skew       time.Duration
		want       bool
		generation bool
	}{
		{name: "current", timestamp: 2000, age: time.Minute, want: true, generation: true},
		{name: "at age bound", timestamp: 1940, age: time.Minute, want: true},
		{name: "older", timestamp: 1939, age: time.Minute},
		{name: "future within skew", timestamp: 2010, age: time.Minute,
			skew: 10 * time.Second, want: true, generation: true},
		{name: "future outside skew", timestamp: 2011, age: time.Minute,
			skew: 10 * time.Second},
		{name: "zero timestamp", age: time.Minute},
		{name: "zero age", timestamp: 2000},
		{name: "negative skew", timestamp: 2000, age: time.Minute,
			skew: -time.Second},
	}
	for _, tc := range cases {
		if got := freshGenerationVote(tc.timestamp, now, tc.age, tc.skew); got != tc.generation {
			t.Fatalf("generation %s: freshness = %v", tc.name, got)
		}

		t.Run(tc.name, func(t *testing.T) {
			if got := freshSignature(tc.timestamp, now, tc.age,
				tc.skew); got != tc.want {
				t.Fatalf("freshness = %v, want %v", got, tc.want)
			}
		})
	}
}
