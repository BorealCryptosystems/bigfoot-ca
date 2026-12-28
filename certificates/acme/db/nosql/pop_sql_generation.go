// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const popSQLPoisonKey = "poisoned"

// retryPoPSQLConflict reruns the complete read, decision, and transaction
// after a confirmed comparison or SQL time-condition rollback. A driver
// error with an uncertain commit result is never retried here.
func retryPoPSQLConflict[T any](ctx context.Context, db *DB,
	apply func() (T, error),
) (T, error) {
	var zero T
	if db == nil {
		return zero, errors.New("ACME PoP store is absent")
	}
	for attempt := 0; attempt <= db.popSQLConflictRetries; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return zero, ctx.Err()
		}
		result, err := apply()
		if err != nil && ctx != nil && ctx.Err() != nil {
			return zero, errors.Join(err, ctx.Err())
		}
		if !db.sqlShared ||
			(!errors.Is(err, database.ErrCompareFailed) &&
				!errors.Is(err, database.ErrTimeConditionFailed)) {
			return result, err
		}
		if attempt == db.popSQLConflictRetries {
			return zero, fmt.Errorf("ACME PoP SQL conflict retry budget exhausted: %w", err)
		}
	}
	return zero, errors.New("ACME PoP SQL conflict loop did not execute")
}

func retryPoPSQLConflictError(ctx context.Context, db *DB,
	apply func() error,
) error {
	_, err := retryPoPSQLConflict(ctx, db, func() (struct{}, error) {
		return struct{}{}, apply()
	})
	return err
}

// capturePoPSQLGeneration records the shared generation before any PoP state
// is read for a mutation. The caller holds popMu through its final Update.
// An unrelated instance changing PoP state then makes the SQL transaction's
// comparison fail without publishing a stale quota or order transition.
func (db *DB) capturePoPSQLGeneration() error {
	return db.capturePoPSQLGenerationContext(context.Background())
}

func (db *DB) capturePoPSQLGenerationContext(ctx context.Context) error {
	if db == nil {
		return errors.New("ACME PoP store is absent")
	}
	if !db.sqlShared {
		return nil
	}
	db.popSQLObservedGeneration = nil
	if _, err := db.getBoundedContext(ctx, popMetadataTable, []byte(popSQLPoisonKey), 32); !nosql.IsErrNotFound(err) {
		if err != nil {
			return err
		}
		return errors.New("ACME PoP SQL requires repair after account deactivation")
	}
	raw, err := db.getBoundedContext(ctx, popMetadataTable, []byte("generation"), 20)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > 20 {
		return errors.New("ACME PoP SQL generation is invalid")
	}
	value, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || value == 0 ||
		strconv.FormatUint(value, 10) != string(raw) {
		return errors.New("ACME PoP SQL generation is invalid")
	}
	db.popSQLObservedGeneration = append([]byte(nil), raw...)
	return nil
}

func (db *DB) clearPoPSQLGeneration() {
	if db != nil && db.sqlShared {
		db.popSQLObservedGeneration = nil
	}
}

// readPoPAccountForMutation returns the exact SQL account row to compare
// atomically with a PoP transition. A deactivation that races with issuance
// must make the transition fail even if it does not advance PoP metadata.
func (db *DB) readPoPAccountForMutation(ctx context.Context,
	accountID string,
) (*dbAccount, []byte, error) {
	if !db.sqlShared {
		account, err := db.getPoPDBAccount(ctx, accountID)
		return account, nil, err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	if ctx == nil {
		return nil, nil, errors.New("ACME PoP account read was cancelled")
	}
	raw, err := db.getBoundedContext(ctx, accountTable, []byte(accountID),
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, nil, err
	}
	var account dbAccount
	if json.Unmarshal(raw, &account) != nil || account.ID != accountID {
		return nil, nil, errors.New("ACME PoP account record is invalid")
	}
	return &account, raw, nil
}
