// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"testing"
	"time"
)

func TestTimeWindow(t *testing.T) {
	const skew = time.Second
	start := time.Unix(1700000000, 0)
	end := start.Add(time.Minute)
	tx := new(Tx)
	tx.AssertServerTimeWindow(start, end, skew)
	op := tx.Operations[0]
	now := start.Add(20 * time.Second)
	for _, tc := range []struct {
		name                  string
		before, server, after time.Time
		ok                    bool
	}{
		{"valid", now, now, now, true},
		{"inclusive start", start, start, start, true},
		{"exclusive expiry", end, end, end, false},
		{"server expired", end.Add(-skew), end, end.Add(-skew), false},
		{"local expiry", end.Add(-skew), end.Add(-skew), end, false},
		{"early server", start, start.Add(-1), start, false},
		{"early caller", start.Add(-1), start, start, false},
		{"server lag boundary", now, now.Add(-skew), now, true},
		{"server ahead boundary", now, now.Add(skew), now, true},
		{"server lag hidden by prior wait", now, now.Add(-2 * skew), now, false},
		{"server ahead", now, now.Add(skew + 1), now, false},
		{"late return", now, now, now.Add(skew + 1), false},
		{"clock reversal", now, now, now.Add(-1), false},
		{"unavailable", now, time.Time{}, now, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if op.TimeCondition(tc.before, tc.server, tc.after) != tc.ok {
				t.Fatal("incorrect time predicate")
			}
		})
	}
	for _, invalid := range []time.Duration{0, -time.Second} {
		op.MaxClockSkew = invalid
		if op.TimeCondition(now, now, now) {
			t.Fatal("unbounded clock comparison")
		}
	}
}
