// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
	"testing"
)

func TestFinishContextListPreservesCauses(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	native := errors.New("list observation failure")
	entries, err := FinishContextList(ctx, []*Entry{{Key: []byte("observed")}}, native)
	if entries != nil || !errors.Is(err, native) || !errors.Is(err, context.Canceled) {
		t.Fatalf("partial list or cause lost: %v", err)
	}
	if entries, err := ReadListContext(t.Context(), nil, nil); entries != nil || !errors.Is(err, ErrOpNotSupported) {
		t.Fatal("absent store accepted")
	}
}
