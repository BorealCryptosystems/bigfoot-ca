// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// orderV3PageRows reads only compact index records. It never loads a core,
// lifecycle proof, PoP binding or public problem while listing orders.
func (db *DB) orderV3PageRows(ctx context.Context, accountID string,
	after []byte, limit int,
) ([]orderIndexV3, []byte, error) {
	if ctx == nil || limit <= 0 ||
		limit > maxAccountOrderProjectionPageKeys {
		return nil, nil, errors.New("invalid ACME account order page request")
	}
	prefix, err := accountOrderPrefix(accountID)
	if err != nil {
		return nil, nil, err
	}
	cursor := prefix
	if len(after) != 0 {
		if len(after) > 255 || len(after) <= len(prefix)+8 ||
			!bytes.HasPrefix(after, prefix) {
			return nil, nil, errors.New("invalid ACME account order cursor")
		}
		cursor = after
	}
	pager, ok := db.db.(database.ContextPager)
	if !ok {
		return nil, nil, database.ErrOpNotSupported
	}
	entries, err := pager.ListPageContext(ctx, accountOrderPageV3Table,
		cursor, limit, maxOrderV3IndexBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("read ACME order index page: %w", err)
	}
	if len(entries) > limit {
		return nil, nil, errors.New("ACME order index page is unavailable")
	}
	rows := make([]orderIndexV3, 0, limit)
	previous := cursor
	var last []byte
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if entry == nil || len(entry.Key) == 0 || len(entry.Key) > 255 ||
			bytes.Compare(entry.Key, previous) <= 0 {
			return nil, nil, errors.New("malformed ACME order index page")
		}
		previous = entry.Key
		if !bytes.HasPrefix(entry.Key, prefix) {
			break
		}
		if len(entry.Key) <= len(prefix)+8 {
			return nil, nil, errors.New("invalid ACME order index key")
		}
		index, err := decodeOrderIndexV3(entry.Value)
		if err != nil || index.AccountID != accountID ||
			index.OrderID != string(entry.Key[len(prefix)+8:]) {
			return nil, nil, errors.New("invalid ACME order index binding")
		}
		rows = append(rows, index)
		last = append(last[:0], entry.Key...)
	}
	// An exact page has an opaque continuation even if the following page is
	// empty. Looking ahead would examine more than the configured page limit.
	if len(entries) == limit && len(rows) == limit {
		return rows, last, nil
	}
	return rows, nil, nil
}

func (db *DB) getAccountOrderPageV3(ctx context.Context,
	accountID string, after []byte, limit int,
) ([]string, []byte, error) {
	rows, next, err := db.orderV3PageRows(ctx, accountID, after, limit)
	if err != nil {
		return nil, nil, err
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Status == acme.StatusProcessing ||
			row.Status == acme.StatusValid ||
			(now.Before(row.ExpiresAt) &&
				(row.Status == acme.StatusPending ||
					row.Status == acme.StatusReady)) {
			ids = append(ids, row.OrderID)
		}
	}
	return ids, next, nil
}

func (db *DB) projectAccountOrdersV3(ctx context.Context,
	accountID string, includeAll bool,
) ([]string, error) {
	var after []byte
	ids := make([]string, 0)
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	for page := 0; page < maxAccountOrderProjectionPages; page++ {
		rows, next, err := db.orderV3PageRows(ctx, accountID, after,
			maxAccountOrderProjectionPageKeys)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if includeAll || now.Before(row.ExpiresAt) &&
				row.Status == acme.StatusPending {
				ids = append(ids, row.OrderID)
			}
		}
		if len(next) == 0 {
			return ids, nil
		}
		after = next
	}
	// A full last page carries a continuation even when it was the final
	// page. Probe one more index key before declaring the projection too large.
	remaining, _, err := db.orderV3PageRows(ctx, accountID, after, 1)
	if err != nil {
		return nil, err
	}
	if len(remaining) == 0 {
		return ids, nil
	}
	return nil, errors.New("ACME account order projection exceeds its limit")
}
