// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// OrderV3IndexIssue is a bounded operator diagnostic. Its identifier has
// already passed the ACME order ID validator; it carries no database error,
// proof, certificate or connection string into CLI output.
type OrderV3IndexIssue struct {
	OrderID string
	Reason  string
}

func (e *OrderV3IndexIssue) Error() string {
	return fmt.Sprintf("ACME order %q index audit: %s", e.OrderID, e.Reason)
}

// AuditOrderV3CompactIndex inventories the durable cores and the compact
// account index on an offline, exclusively owned store. Repair inserts only
// missing entries whose core, state, quota reservation and referenced details
// have been verified. Conflicting, malformed and orphaned entries need an
// explicit operator investigation; this method never overwrites or deletes.
func (db *DB) AuditOrderV3CompactIndex(ctx context.Context, repair bool) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if db == nil || !db.offlineOrderMaintenance || ctx == nil ||
		!orderV3WritersIntegrated {
		return errors.New("offline ACME order index audit is unavailable")
	}
	active, err := db.orderV3ActiveContext(ctx)
	if err != nil {
		return fmt.Errorf("ACME maintenance schema is unavailable: %w", err)
	}
	if !active {
		return errors.New("ACME order index audit requires active v3")
	}
	if err := db.scanOrderV3CoresForIndex(ctx, repair, false); err != nil {
		return err
	}
	if err := db.scanOrderV3IndexForCores(ctx); err != nil {
		return err
	}
	if repair {
		if err := db.scanOrderV3CoresForIndex(ctx, true, true); err != nil {
			return err
		}
		return db.scanOrderV3CoresForIndex(ctx, false, false)
	}
	return nil
}

func (db *DB) scanOrderV3CoresForIndex(ctx context.Context,
	allowMissing, insertMissing bool,
) error {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded ACME order index reads are unavailable")
	}
	var after []byte
	for {
		page, err := db.boundedPage(ctx, orderCoreV3Table, after,
			maxOrderV3CoreBytes)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, entry := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry == nil || !validAccountOrderID(string(entry.Key)) {
				return errors.New("ACME order core key is malformed")
			}
			order, err := db.loadOrderV3WithIndex(ctx,
				string(entry.Key), false)
			if err != nil || !bytes.Equal(order.coreRaw, entry.Value) {
				return &OrderV3IndexIssue{
					OrderID: string(entry.Key), Reason: "invalid durable records",
				}
			}
			key, want, err := compactIndexForOrderV3(order)
			if err != nil {
				return &OrderV3IndexIssue{
					OrderID: string(entry.Key), Reason: "cannot form an index",
				}
			}
			got, err := getter.GetBounded(accountOrderPageV3Table,
				key, maxOrderV3IndexBytes)
			switch {
			case err == nil && bytes.Equal(got, want):
			case nosql.IsErrNotFound(err) && allowMissing:
				if insertMissing {
					if err := db.insertMissingOrderV3Index(
						entry.Key, order, key, want); err != nil {
						return err
					}
				}
			case nosql.IsErrNotFound(err):
				return &OrderV3IndexIssue{
					OrderID: string(entry.Key), Reason: "compact index is missing",
				}
			default:
				return &OrderV3IndexIssue{
					OrderID: string(entry.Key), Reason: "compact index conflicts",
				}
			}
			after = bytes.Clone(entry.Key)
		}
	}
}

func (db *DB) scanOrderV3IndexForCores(ctx context.Context) error {
	var after []byte
	for {
		page, err := db.boundedPage(ctx, accountOrderPageV3Table,
			after, maxOrderV3IndexBytes)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, entry := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry == nil {
				return errors.New("ACME order index row is malformed")
			}
			index, err := decodeOrderIndexV3(entry.Value)
			if err != nil {
				return errors.New("ACME order index row is malformed")
			}
			order, err := db.loadOrderV3WithIndex(ctx,
				index.OrderID, false)
			if err != nil {
				return &OrderV3IndexIssue{
					OrderID: index.OrderID, Reason: "indexed core is invalid or absent",
				}
			}
			key, want, err := compactIndexForOrderV3(order)
			if err != nil || !bytes.Equal(entry.Key, key) ||
				!bytes.Equal(entry.Value, want) {
				return &OrderV3IndexIssue{
					OrderID: index.OrderID, Reason: "index row is orphaned or divergent",
				}
			}
			after = bytes.Clone(entry.Key)
		}
	}
}

func compactIndexForOrderV3(order *dbOrder) ([]byte, []byte, error) {
	if order == nil {
		return nil, nil, errors.New("ACME order is unavailable")
	}
	key, err := accountOrderIndexKey(order)
	if err != nil {
		return nil, nil, err
	}
	var state orderStateV3
	if err := canonicalOrderJSON(order.stateRaw, &state,
		maxOrderV3StateBytes); err != nil {
		return nil, nil, err
	}
	value, err := encodeOrderIndexV3(orderIndexV3{
		AccountID: order.AccountID,
		OrderID:   order.ID,
		Status:    order.Status,
		ExpiresAt: order.ExpiresAt,
		Revision:  state.Revision,
		CoreHash:  sha256.Sum256(order.coreRaw),
	})
	return key, value, err
}

func (db *DB) insertMissingOrderV3Index(id []byte, order *dbOrder,
	key, value []byte,
) error {
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, id, order.coreRaw)
	tx.Cmp(orderStateV3Table, id, order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, key, nil)
	tx.Set(accountOrderPageV3Table, key, value)
	if err := db.db.Update(tx); err != nil {
		return &OrderV3IndexIssue{
			OrderID: string(id), Reason: "index insertion outcome is uncertain",
		}
	}
	return nil
}
