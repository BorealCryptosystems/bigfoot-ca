// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/smallstep/nosql/database"
)

// decision recomputes an explicitly storage-only decision after a confirmed
// full transaction abort. Callers must keep all tentative state inside action
// (or reset their output on each call). No signing, delivery, random identity
// generation or external callback belongs here. Unknown outcomes are returned
// immediately. run itself, and NoSQL callbacks, are still single-attempt.
func (s *Store) decision(ctx context.Context, action func(transaction) error) error {
	return retryDecision(ctx, func() error { return s.run(true, action) })
}

func retryDecision(ctx context.Context, attemptDecision func() error) error {
	// Match the bounded contention budget of the existing NoSQL SQL batch
	// writer. Each attempt also obeys the connection's operation timeout.
	const attempts = 16
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := attemptDecision()
		if !errors.Is(err, database.ErrTransactionAborted) || attempt == attempts-1 {
			return err
		}
		window := time.Millisecond << min(attempt, 5)
		timer := time.NewTimer(window/2 + time.Duration(rand.Int64N(int64(window/2)+1)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return database.ErrTransactionAborted
}
