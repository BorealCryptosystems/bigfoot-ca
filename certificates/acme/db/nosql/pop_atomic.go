// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popTransactionValue struct {
	entry  *database.TxEntry
	value  []byte
	exists bool
}

const maxPoPTransactionReadbackBytes = 32 << 20

// updatePoPAtomic compares the complete write set with its old and proposed
// values if Update reports an error. A mixed or unreadable result closes the
// PoP gate; no compensating write is inferred from an ambiguous return.
// The caller holds popMu while this method runs.
func (db *DB) updatePoPAtomic(tx *database.Tx) error {
	return db.updatePoPAtomicWithGeneration(tx, true, time.Time{})
}

func (db *DB) updatePoPAtomicContext(ctx context.Context, tx *database.Tx) error {
	return db.updatePoPAtomicWithGenerationContext(ctx, tx, true, time.Time{})
}

// Account deactivation and exact post-effect trace preservation may proceed
// without the damaged PoP generation/index. They do not admit new issuance.
func (db *DB) updatePoPAtomicNoGeneration(tx *database.Tx) error {
	return db.updatePoPAtomicNoGenerationContext(context.Background(), tx)
}

func (db *DB) updatePoPAtomicNoGenerationContext(ctx context.Context, tx *database.Tx) error {
	return db.updatePoPAtomicWithGenerationContext(ctx, tx, false, time.Time{})
}

// A signer that already holds a durable claim may preserve its exact result
// after another SQL instance quarantines PoP. This path never admits or
// claims a new signing operation.
func (db *DB) poPTracePreservationQuarantined() (bool, error) {
	return db.poPTracePreservationQuarantinedContext(context.Background())
}

func (db *DB) poPTracePreservationQuarantinedContext(ctx context.Context) (bool, error) {
	if db.popPoisoned {
		return true, nil
	}
	if !db.sqlShared {
		return false, nil
	}
	_, err := db.getBoundedContext(ctx, popMetadataTable,
		[]byte(popSQLPoisonKey), 32)
	if nosql.IsErrNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	db.popReady = false
	db.popPoisoned = true
	return true, nil
}

// Creation binds every authorization to the same expiry as the order.
// SQL checks its own clock after all row comparisons. Embedded stores have
// no shared server clock: under accountMu and popMu, check local time again
// immediately before submitting the atomic write, after all read-back work.
func (db *DB) updatePoPBeforeSigning(tx *database.Tx, deadline time.Time) error {
	return db.updatePoPBeforeSigningContext(context.Background(), tx, deadline)
}

func (db *DB) updatePoPBeforeSigningContext(ctx context.Context, tx *database.Tx, deadline time.Time) error {
	if deadline.IsZero() {
		return acme.NewError(acme.ErrorOrderNotReadyType, "PoP order has no expiry")
	}
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
	}
	err := db.updatePoPAtomicWithGenerationContext(ctx, tx, true, deadline)
	if errors.Is(err, database.ErrTimeConditionFailed) {
		return acme.NewError(acme.ErrorOrderNotReadyType, "PoP order is expired")
	}
	return err
}

func (db *DB) updatePoPAtomicWithGeneration(tx *database.Tx,
	advanceGeneration bool, deadline time.Time,
) error {
	return db.updatePoPAtomicWithGenerationContext(context.Background(), tx, advanceGeneration, deadline)
}

func (db *DB) updatePoPAtomicWithGenerationContext(ctx context.Context, tx *database.Tx,
	advanceGeneration bool, deadline time.Time,
) error {
	if ctx == nil {
		return errors.New("PoP transaction context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if tx == nil || len(tx.Operations) == 0 {
		return errors.New("ACME PoP transaction is empty")
	}
	if advanceGeneration && db.popCapacity > 0 {
		if err := db.extendPoPCapacityIndexContext(ctx, tx); err != nil {
			if ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			if db.sqlShared && len(db.popSQLObservedGeneration) != 0 {
				current, readErr := db.getBoundedContext(ctx, popMetadataTable,
					[]byte("generation"), 20)
				if readErr != nil {
					err = errors.Join(err, readErr)
				}
				if readErr == nil &&
					!bytes.Equal(current, db.popSQLObservedGeneration) {
					return database.ErrCompareFailed
				}
			}
			db.popReady = false
			return err
		}
		var generation uint64
		var err error
		if db.sqlShared {
			if len(db.popSQLObservedGeneration) == 0 {
				return errors.New("ACME PoP SQL transaction lacks an initial generation")
			}
			generation, err = strconv.ParseUint(
				string(db.popSQLObservedGeneration), 10, 64)
		} else {
			generation, err = db.readPoPGenerationContext(ctx)
		}
		if err != nil {
			if ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			db.popReady = false
			return fmt.Errorf("ACME PoP generation is unavailable: %w", err)
		}
		if generation == math.MaxUint64 {
			db.popReady = false
			return errors.New("ACME PoP generation is exhausted")
		}
		tx.Set(popMetadataTable, []byte("generation"),
			[]byte(strconv.FormatUint(generation+1, 10)))
	}
	old := make([]popTransactionValue, 0, len(tx.Operations))
	readbackBytes := 0
	for _, entry := range tx.Operations {
		if entry != nil && (entry.Cmd == database.CmpOrRollback ||
			entry.Cmd == database.BeforeServerTime ||
			entry.Cmd == database.AtOrAfterServerTime) {
			continue
		}
		if entry == nil || entry.Cmd != database.Set &&
			entry.Cmd != database.Delete {
			return errors.New("ACME PoP transaction has an unsupported operation")
		}
		valueLimit, limitErr := db.poPRecordValueLimit(entry.Bucket)
		if limitErr != nil {
			valueLimit = database.MaxBoundedGetValueBytes
		}
		if len(entry.Value) > valueLimit ||
			len(entry.Value) > maxPoPTransactionReadbackBytes-readbackBytes {
			return errors.New("ACME PoP transaction read-back budget is exceeded")
		}
		readbackBytes += len(entry.Value)
		value, exists, err := db.readPoPTransactionValueContext(ctx, entry)
		if err != nil {
			return err
		}
		if len(value) > maxPoPTransactionReadbackBytes-readbackBytes {
			return errors.New("ACME PoP transaction read-back budget is exceeded")
		}
		readbackBytes += len(value)
		old = append(old, popTransactionValue{
			entry: entry, value: value, exists: exists,
		})
	}
	if db.sqlShared && advanceGeneration && db.popCapacity > 0 {
		fenced := new(database.Tx)
		fenced.Cmp(popMetadataTable, []byte(popSQLPoisonKey), nil)
		fenced.Cmp(popMetadataTable, []byte("generation"),
			db.popSQLObservedGeneration)
		fenced.Operations = append(fenced.Operations, tx.Operations...)
		tx = fenced
	}
	if db.sqlShared {
		if err := normalizePoPTimeGuardTx(tx); err != nil {
			return err
		}
	}
	if !db.sqlShared && !deadline.IsZero() && !time.Now().Before(deadline) {
		return database.ErrTimeConditionFailed
	}
	if err := db.updateContext(ctx, tx); err == nil {
		return nil
	} else {
		if db.sqlShared && (errors.Is(err, database.ErrCompareFailed) ||
			errors.Is(err, database.ErrTimeConditionFailed)) {
			return err
		}
		// A failed submission may have committed. Finish its bounded, read-only
		// consistency check without replaying the transaction, even if the request
		// was cancelled. Driver operation timeouts still apply to these reads.
		observe := context.WithoutCancel(ctx)
		unchanged, committed := true, true
		for _, previous := range old {
			value, exists, readErr := db.readPoPTransactionValueContext(observe, previous.entry)
			if readErr != nil {
				db.popReady = false
				return fmt.Errorf("ACME PoP transaction outcome is unreadable: %w",
					errors.Join(err, readErr))
			}
			if exists != previous.exists ||
				!bytes.Equal(value, previous.value) {
				unchanged = false
			}
			if previous.entry.Cmd == database.Set {
				if !exists || !bytes.Equal(value, previous.entry.Value) {
					committed = false
				}
			} else if exists {
				committed = false
			}
		}
		if !unchanged && !committed {
			db.popReady = false
			return fmt.Errorf("ACME PoP transaction state is inconsistent after error: %w",
				err)
		}
		return fmt.Errorf("ACME PoP transaction outcome is uncertain after read-back: %w",
			err)
	}
}

// A temporal decision is checked only after every comparison has acquired
// its SQL lock. Keep the original order within each operation class.
func normalizePoPTimeGuardTx(tx *database.Tx) error {
	if tx == nil {
		return errors.New("ACME PoP SQL transaction is unavailable")
	}
	operations := tx.Operations
	for _, entry := range operations {
		if entry == nil {
			return errors.New("ACME PoP SQL transaction has a nil operation")
		}
		switch entry.Cmd {
		case database.CmpOrRollback, database.BeforeServerTime,
			database.AtOrAfterServerTime, database.Set, database.Delete:
		default:
			return errors.New("ACME PoP SQL transaction has an unsupported operation")
		}
	}
	tx.Operations = nil
	for _, entry := range operations {
		if entry.Cmd == database.CmpOrRollback {
			tx.Operations = append(tx.Operations, entry)
		}
	}
	for _, entry := range operations {
		if entry.Cmd == database.BeforeServerTime ||
			entry.Cmd == database.AtOrAfterServerTime {
			tx.Operations = append(tx.Operations, entry)
		}
	}
	for _, entry := range operations {
		if entry.Cmd == database.Set || entry.Cmd == database.Delete {
			tx.Operations = append(tx.Operations, entry)
		}
	}
	return nil
}

func (db *DB) readPoPGeneration() (uint64, error) {
	return db.readPoPGenerationContext(context.Background())
}

func (db *DB) readPoPGenerationContext(ctx context.Context) (uint64, error) {
	data, err := db.getBoundedContext(ctx, popMetadataTable, []byte("generation"), 20)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 || len(data) > 20 {
		return 0, errors.New("ACME PoP generation is corrupt")
	}
	generation, err := strconv.ParseUint(string(data), 10, 64)
	if err != nil || generation == 0 {
		return 0, errors.New("ACME PoP generation is corrupt")
	}
	return generation, nil
}

func (db *DB) readPoPTransactionValueContext(ctx context.Context, entry *database.TxEntry) (
	[]byte, bool, error,
) {
	valueLimit, limitErr := db.poPRecordValueLimit(entry.Bucket)
	if limitErr != nil {
		valueLimit = database.MaxBoundedGetValueBytes
	}
	value, err := db.getBoundedContext(ctx, entry.Bucket, entry.Key,
		valueLimit)
	if nosql.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return value, true, nil
}
