//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestSerializationRetryClassification(t *testing.T) {
	serialization := &pgconn.PgError{Code: "40001"}
	if !isSerializationFailure(serialization) {
		t.Fatal("PostgreSQL serialization failure was not recognized")
	}
	if isSerializationFailure(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("uniqueness conflict was classified as a serialization failure")
	}
	if isSerializationFailure(errors.New("connection lost")) {
		t.Fatal("uncertain connection error was classified as a serialization failure")
	}
}

func TestSerializationRetriesWholeOperationAndStops(t *testing.T) {
	serialization := &pgconn.PgError{Code: "40001"}
	attempts := 0
	err := retrySerialization(func() (error, bool) {
		attempts++
		if attempts < 3 {
			return serialization, true
		}
		return nil, false
	})
	if err != nil || attempts != 3 {
		t.Fatalf("retry result: attempts=%d err=%v", attempts, err)
	}

	attempts = 0
	err = retrySerialization(func() (error, bool) {
		attempts++
		return serialization, true
	})
	if attempts != maxSerializationAttempts ||
		!strings.Contains(err.Error(), "serialization retry limit exhausted") ||
		!isSerializationFailure(err) {
		t.Fatalf("retry exhaustion: attempts=%d err=%v", attempts, err)
	}

	attempts = 0
	uncertain := errors.New("commit acknowledgement lost")
	err = retrySerialization(func() (error, bool) {
		attempts++
		return uncertain, false
	})
	if attempts != 1 || !errors.Is(err, uncertain) {
		t.Fatalf("uncertain commit was retried: attempts=%d err=%v", attempts, err)
	}
}

func TestSerializationRetryDelayIsBounded(t *testing.T) {
	for attempt := 0; attempt < maxSerializationAttempts; attempt++ {
		window := time.Millisecond << min(attempt, 5)
		delay := serializationRetryDelay(attempt)
		if delay < window/2 || delay > window {
			t.Fatalf("attempt %d: delay %v outside [%v,%v]", attempt, delay, window/2, window)
		}
	}
}
