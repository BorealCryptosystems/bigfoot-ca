// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popTransactionValue struct {
	entry  *database.TxEntry
	value  []byte
	exists bool
}

// updatePoPAtomic compares the complete write set with its old and proposed
// values if Update reports an error. A mixed or unreadable result closes the
// PoP gate; no compensating write is inferred from an ambiguous return.
// The caller holds popMu while this method runs.
func (db *DB) updatePoPAtomic(tx *database.Tx) error {
	return db.updatePoPAtomicWithGeneration(tx, true)
}

// Quarantined account deactivation is the sole PoP mutation allowed when the
// generation record itself is corrupt. Its account write must still persist.
func (db *DB) updatePoPAtomicNoGeneration(tx *database.Tx) error {
	return db.updatePoPAtomicWithGeneration(tx, false)
}

func (db *DB) updatePoPAtomicWithGeneration(tx *database.Tx,
	advanceGeneration bool,
) error {
	if tx == nil || len(tx.Operations) == 0 {
		return errors.New("ACME PoP transaction is empty")
	}
	if advanceGeneration && db.popCapacity > 0 {
		if err := db.extendPoPCapacityIndex(tx); err != nil {
			if db.sqlShared && len(db.popSQLObservedGeneration) != 0 {
				current, readErr := db.db.Get(popMetadataTable,
					[]byte("generation"))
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
			generation, err = db.readPoPGeneration()
		}
		if err != nil || generation == math.MaxUint64 {
			db.popReady = false
			return errors.New("ACME PoP generation is unavailable or exhausted")
		}
		tx.Set(popMetadataTable, []byte("generation"),
			[]byte(strconv.FormatUint(generation+1, 10)))
	}
	old := make([]popTransactionValue, 0, len(tx.Operations))
	for _, entry := range tx.Operations {
		if entry != nil && entry.Cmd == database.CmpOrRollback {
			continue
		}
		if entry == nil || entry.Cmd != database.Set &&
			entry.Cmd != database.Delete {
			return errors.New("ACME PoP transaction has an unsupported operation")
		}
		value, exists, err := db.readPoPTransactionValue(entry)
		if err != nil {
			return err
		}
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
	if err := db.db.Update(tx); err == nil {
		return nil
	} else {
		if db.sqlShared && errors.Is(err, database.ErrCompareFailed) {
			return err
		}
		unchanged, committed := true, true
		for _, previous := range old {
			value, exists, readErr := db.readPoPTransactionValue(
				previous.entry)
			if readErr != nil {
				db.popReady = false
				return fmt.Errorf("ACME PoP transaction outcome is unreadable: %w",
					readErr)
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

func (db *DB) readPoPGeneration() (uint64, error) {
	data, err := db.db.Get(popMetadataTable, []byte("generation"))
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

func (db *DB) readPoPTransactionValue(entry *database.TxEntry) (
	[]byte, bool, error,
) {
	value, err := db.db.Get(entry.Bucket, entry.Key)
	if nosql.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return append([]byte(nil), value...), true, nil
}
