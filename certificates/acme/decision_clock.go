// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"
	"time"
)

func acmeSharedSQL(db DB) bool {
	store, ok := db.(SQLFinalizationStore)
	return ok && store.SQLSharedFinalization()
}

// acmeDecisionNow uses a store-provided clock when one is available. SQL
// stores use their server clock; embedded stores and existing DB interfaces
// retain the injectable local clock.
func acmeDecisionNow(ctx context.Context, db DB) (time.Time, error) {
	if timed, ok := db.(interface {
		ACMEDecisionNow(context.Context) (time.Time, error)
	}); ok {
		return timed.ACMEDecisionNow(ctx)
	}
	if acmeSharedSQL(db) {
		return time.Time{}, errors.New("ACME SQL decision clock is unavailable")
	}
	return clock.Now(), nil
}

// DecisionNow returns the clock used for ACME decisions. SQL stores supply
// their server time; embedded stores use the injectable local clock. An SQL
// store without a working decision clock returns an error, never local time.
func DecisionNow(ctx context.Context, db DB) (time.Time, error) {
	return acmeDecisionNow(ctx, db)
}
