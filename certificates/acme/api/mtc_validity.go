// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// Use the effective, backdated start of the order. Go normalizes a missing
// day into the next month, whereas a calendar term ends on the last day of
// the target month. Never issue past the configured CA's validity.
func setMTCCalendarValidity(order *acme.Order, requestedEnd time.Time, months int, issuerEnd time.Time) *acme.Error {
	start := order.NotBefore.UTC()
	if months < 1 || months > 12 || issuerEnd.IsZero() || start.IsZero() {
		return acme.NewErrorISE("invalid MTC calendar validity configuration")
	}
	year, month, day := start.Date()
	target := month + time.Month(months)
	last := time.Date(year, target+1, 0, 0, 0, 0, 0, time.UTC).Day()
	end := time.Date(year, target, min(day, last), start.Hour(), start.Minute(), start.Second(), start.Nanosecond(), time.UTC)
	if end.After(issuerEnd) || (!requestedEnd.IsZero() && !requestedEnd.Equal(end)) {
		return acme.NewError(acme.ErrorMalformedType, "requested validity is incompatible with the MTC certificate term or issuer expiry")
	}
	order.NotAfter = end
	return nil
}
