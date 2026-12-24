// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"testing"
	"time"
)

func TestMTCLocalRefreshSchedule(t *testing.T) {
	base := time.Unix(1700000000, 0)
	for _, pair := range []localTimes{
		{ca: base, mirror: base.Add(time.Second)},
		{mirror: base, ca: base.Add(time.Second)},
	} {
		if pair.fresh(base, 3*time.Second) || !pair.fresh(base.Add(3*time.Second), 3*time.Second) ||
			pair.fresh(base.Add(3*time.Second+time.Nanosecond), 3*time.Second) {
			t.Fatal("future or expired signature accepted, or exact limit refused")
		}
		if !pair.due(base.Add(time.Second), 3*time.Second, time.Second) ||
			pair.due(base.Add(11*time.Hour), 24*time.Hour, time.Minute) ||
			!pair.due(base.Add(12*time.Hour), 24*time.Hour, time.Minute) ||
			!pair.due(base.Add(9*time.Hour), 24*time.Hour, 15*time.Hour) {
			t.Fatal("refresh failed to reserve a poll or would sign on each tick")
		}
	}
}
