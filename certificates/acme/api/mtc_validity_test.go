// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestMTCCalendarValidity(t *testing.T) {
	for _, tc := range []struct{ start, end string }{
		{"2026-12-20", "2027-03-20"},
		{"2027-01-31", "2027-04-30"},
		{"2027-11-30", "2028-02-29"},
		{"2028-11-30", "2029-02-28"},
		{"2027-05-31", "2027-08-31"},
	} {
		t.Run(tc.start, func(t *testing.T) {
			parse := func(value string) time.Time {
				at, err := time.Parse(time.RFC3339, value+"T11:55:37Z")
				if err != nil {
					t.Fatal(err)
				}
				return at
			}
			order := &acme.Order{NotBefore: parse(tc.start)}
			end := parse(tc.end)
			if err := setMTCCalendarValidity(order, time.Time{}, 3, end); err != nil || !order.NotAfter.Equal(end) {
				t.Fatalf("end %v, error %v", order.NotAfter, err)
			}
			if setMTCCalendarValidity(order, end, 3, end.Add(-time.Second)) == nil ||
				setMTCCalendarValidity(order, end.Add(time.Second), 3, end.Add(time.Hour)) == nil ||
				setMTCCalendarValidity(order, end, 3, time.Time{}) == nil ||
				setMTCCalendarValidity(order, end, 13, end.AddDate(2, 0, 0)) == nil {
				t.Fatal("invalid term accepted")
			}
		})
	}
}
