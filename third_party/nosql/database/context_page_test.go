// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
	"testing"
)

func TestContextPageDiagnostics(t *testing.T) {
	native := errors.New("native page failure")
	partial := []*Entry{{
		Key:   []byte("public-key"),
		Value: []byte("public-value"),
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, cause := range []error{nil, native, ErrNotFound} {
		got, err := FinishContextPage(ctx, partial, cause)
		if got != nil || !errors.Is(err, context.Canceled) || IsErrNotFound(err) || cause != nil && !errors.Is(err, cause) {
			t.Fatalf("partial page or diagnostic lost: %v", err)
		}
	}
	got, err := FinishContextPage(t.Context(), partial, native)
	if got != nil || err != native {
		t.Fatal("native error lost")
	}
	got, err = FinishContextPage(nil, partial, native)
	if got != nil || !errors.Is(err, native) {
		t.Fatal("nil context lost error")
	}
	got, err = FinishContextPage(t.Context(), partial, nil)
	if err != nil || len(got) != 1 || got[0] != partial[0] {
		t.Fatal("successful page changed")
	}
}
