// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

// ContextPager reads a bounded page after an exclusive binary key cursor.
// Limits are those of ValidateListPage. Returned keys and values belong to the
// caller; the bucket identifier retains the same ownership as ListPage.
// A failure or observed cancellation returns no partial page and retains its
// causes. Empty success means end of the current scan, not a stable snapshot
// across pages. No retry, mutation or new connection pool is performed.
// Local native waits are not interruptible; cancellation is checked before and
// after the bounded read. Shared drivers use the caller context and configured
// operation deadline on the existing pool, never an owner's reserved session.
type ContextPager interface {
	ListPageContext(context.Context, []byte, []byte, int, int) ([]*Entry, error)
}

// ValidateContextListPage checks context and page limits before accessing storage.
func ValidateContextListPage(ctx context.Context, after []byte, limit, maxValueBytes int) error {
	if ctx == nil {
		return errors.New("bounded page context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ValidateListPage(after, limit, maxValueBytes)
}

// FinishContextPage discards partial data while retaining native and context
// causes. As with a point read, successful observation has no durable effect.
func FinishContextPage(ctx context.Context, entries []*Entry, err error) ([]*Entry, error) {
	if _, err := FinishContextRead(ctx, nil, err); err != nil {
		return nil, err
	}
	return entries, nil
}
