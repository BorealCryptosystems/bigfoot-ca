// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestContextReadDiagnostics(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer release()
	native := errors.New("native read diagnostic")
	for _, cause := range []error{nil, native, ErrNotFound, sql.ErrNoRows} {
		for _, ctx := range []context.Context{canceled, expired} {
			value, err := FinishContextRead(ctx, []byte("partial"), cause)
			if value != nil || !errors.Is(err, ctx.Err()) || IsErrNotFound(err) {
				t.Fatalf("cancelled read returned data or absence: %v", err)
			}
			if cause != nil && !errors.Is(err, cause) {
				t.Fatalf("native diagnostic lost: %v", err)
			}
			if IsErrNotFound(fmt.Errorf("wrapped: %w", err)) {
				t.Fatal("wrapped cancellation became absence")
			}
		}
	}
	value, err := FinishContextRead(t.Context(), []byte("result"), nil)
	if string(value) != "result" || err != nil {
		t.Fatalf("successful read lost: %v", err)
	}
	value, err = FinishContextRead(t.Context(), []byte("partial"), native)
	if value != nil || err != native {
		t.Fatal("native failure or partial result mishandled")
	}
	value, err = FinishContextRead(nil, []byte("partial"), native)
	if value != nil || !errors.Is(err, native) {
		t.Fatal("nil context lost diagnostic")
	}
}
