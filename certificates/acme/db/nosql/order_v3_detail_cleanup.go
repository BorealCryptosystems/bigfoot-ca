// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var orderV3LifecycleCleanupCursorKey = []byte("lifecycle-cleanup-cursor")
var orderV3ProblemCleanupCursorKey = []byte("problem-cleanup-cursor")

// CleanupOrderV3OrphanDetails examines at most limit persisted detail rows.
// A detail version is removed only if the corresponding current state does
// not reference its exact digest. State and detail are compared in the same
// transaction as the account byte counter. The immutable core is retained
// until its detail history has been cleaned, so ownership is always known.
// Callers may invoke this periodically; cursor records distribute work over
// the whole table rather than repeatedly scanning its first page.
func (db *DB) CleanupOrderV3OrphanDetails(ctx context.Context,
	limit int,
) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if db == nil || ctx == nil ||
		limit < 2 || limit > 64 {
		return 0, errors.New("invalid ACME order detail cleanup request")
	}
	active, err := db.orderV3ActiveContext(ctx)
	if err != nil {
		return 0, fmt.Errorf("ACME maintenance schema is unavailable: %w", err)
	}
	if !active {
		return 0, errors.New("ACME order v3 cleanup requires active schema")
	}
	first, err := db.cleanupOrderV3DetailTable(ctx,
		orderLifecycleV3Table, orderV3LifecycleCleanupCursorKey,
		limit/2)
	if err != nil {
		return first, err
	}
	second, err := db.cleanupOrderV3DetailTable(ctx,
		orderProblemV3Table, orderV3ProblemCleanupCursorKey,
		limit-first)
	return first + second, err
}

func (db *DB) cleanupOrderV3DetailTable(ctx context.Context,
	table, cursorKey []byte, limit int,
) (int, error) {
	cursor, err := db.boundedValue(orderV3MetaTable, cursorKey, 255)
	if nosql.IsErrNotFound(err) {
		cursor = nil
	} else if err != nil || len(cursor) == 0 || len(cursor) > 255 {
		return 0, errors.New("invalid ACME detail cleanup cursor")
	}
	page, err := db.boundedPage(ctx, table, cursor, maxOrderV3DetailBytes)
	if err != nil {
		return 0, err
	}
	if len(page) == 0 {
		if cursor != nil {
			tx := new(database.Tx)
			tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
			tx.Cmp(orderV3MetaTable, cursorKey, cursor)
			tx.Del(orderV3MetaTable, cursorKey)
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			return 0, db.db.Update(tx)
		}
		return 0, nil
	}
	if limit > len(page) {
		limit = len(page)
	}
	for i := 0; i < limit; i++ {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := db.cleanupOneOrderV3Detail(ctx, table, cursorKey,
			cursor, page[i]); err != nil {
			return i, err
		}
		cursor = bytes.Clone(page[i].Key)
	}
	return limit, nil
}

func (db *DB) cleanupOneOrderV3Detail(ctx context.Context, table, cursorKey,
	cursor []byte, entry *database.Entry,
) error {
	if ctx == nil {
		return errors.New("ACME order detail cleanup context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry == nil || len(entry.Value) == 0 ||
		len(entry.Value) > maxOrderV3DetailBytes {
		return errors.New("invalid ACME order detail cleanup row")
	}
	separator := bytes.LastIndexByte(entry.Key, '|')
	if separator <= 0 || len(entry.Key)-separator-1 != 2*sha256.Size ||
		!validAccountOrderID(string(entry.Key[:separator])) {
		return errors.New("invalid ACME order detail cleanup key")
	}
	orderID := entry.Key[:separator]
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], entry.Key[separator+1:]); err != nil ||
		sha256.Sum256(entry.Value) != digest {
		return errors.New("invalid ACME order detail digest")
	}
	canonicalKey, err := orderV3DetailKey(string(orderID), digest)
	if err != nil || !bytes.Equal(canonicalKey, entry.Key) {
		return errors.New("noncanonical ACME order detail key")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded ACME detail cleanup reads unavailable")
	}
	coreRaw, err := getter.GetBounded(orderCoreV3Table,
		orderID, maxOrderV3CoreBytes)
	if err != nil {
		return errors.New("ACME detail owner core is unavailable")
	}
	var core orderCoreV3
	if canonicalOrderJSON(coreRaw, &core, maxOrderV3CoreBytes) != nil ||
		core.Version != 3 || core.ID != string(orderID) {
		return errors.New("ACME detail owner core is invalid")
	}
	stateRaw, err := getter.GetBounded(orderStateV3Table,
		orderID, maxOrderV3StateBytes)
	if err != nil {
		return errors.New("ACME detail owner state is unavailable")
	}
	var state orderStateV3
	if canonicalOrderJSON(stateRaw, &state, maxOrderV3StateBytes) != nil ||
		state.CoreHash != sha256.Sum256(coreRaw) ||
		!validOrderV3State(core, state) {
		return errors.New("ACME detail owner state is invalid")
	}
	current := state.LifecycleHash
	if bytes.Equal(table, orderProblemV3Table) {
		current = state.ProblemHash
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderV3MetaTable, cursorKey, cursor)
	tx.Cmp(orderStateV3Table, orderID, stateRaw)
	tx.Cmp(table, entry.Key, entry.Value)
	if current == nil || *current != digest {
		owner := &dbOrder{
			AccountID:     core.AccountID,
			ProvisionerID: core.ProvisionerID,
			PoP:           core.PoP,
		}
		if err := db.updateOrderV3QuotaTx(tx, owner, 0,
			-int64(len(entry.Key)+len(entry.Value)), false, false); err != nil {
			return err
		}
		tx.Del(table, entry.Key)
	}
	tx.Set(orderV3MetaTable, cursorKey, entry.Key)
	if err := ctx.Err(); err != nil {
		return err
	}
	return db.db.Update(tx)
}
