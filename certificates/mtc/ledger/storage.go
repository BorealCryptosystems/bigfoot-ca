// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// MTC limits the complete wire log entry to 65,535 bytes. Other fixed records
// in the local journal are smaller. Variable certificate payloads retain their
// existing caller bounds and are selected separately by readLimit/writeLimit.
const journalRecordLimit = 65535

func openJournalStore(path string) (database.AtomicStore, error) {
	opened, err := nosql.New(nosql.BBoltDriver, path, nosql.WithFileOptions(database.FileOptions{
		LockTimeout: time.Second,
	}))
	if err != nil {
		return nil, err
	}
	store, ok := opened.(database.AtomicStore)
	if !ok {
		return nil, errors.Join(database.ErrOpNotSupported, opened.Close())
	}
	return store, nil
}

func (j *Journal) read(action func(database.ReadTransaction) error) error {
	return j.readLimit(journalRecordLimit, action)
}

func (j *Journal) write(action func(database.WriteTransaction) error) error {
	return j.writeLimit(journalRecordLimit, action)
}

func (j *Journal) readLimit(limit int, action func(database.ReadTransaction) error) error {
	if j == nil || j.db == nil {
		return ErrCorrupt
	}
	return j.db.View(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: max(journalRecordLimit, limit),
	}, action)
}

func (j *Journal) writeLimit(limit int, action func(database.WriteTransaction) error) error {
	if j == nil || j.db == nil {
		return ErrCorrupt
	}
	return j.db.Modify(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: max(journalRecordLimit, limit),
	}, action)
}

func certificateRecordLimit(maxDER int) int {
	if maxDER > math.MaxInt-8 {
		return math.MaxInt
	}
	return maxDER + 8
}

func createJournalTable(tx database.WriteTransaction, name []byte) ([]byte, error) {
	if err := tx.CreateTable(name); err != nil {
		return nil, err
	}
	return name, nil
}

func requireJournalTables(tx database.ReadTransaction, tables ...[]byte) error {
	for _, table := range tables {
		exists, err := tx.TableExists(table)
		if err != nil {
			return errors.Join(ErrCorrupt, err)
		}
		if !exists {
			return errors.Join(ErrCorrupt, database.ErrTableNotFound)
		}
	}
	return nil
}

func journalPrefix(tx database.ReadTransaction, table, key []byte, limit int) ([]byte, int64, error) {
	value, size, err := tx.GetPrefix(table, key, limit)
	if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, errors.Join(ErrCorrupt, err)
	}
	return value, size, nil
}

func journalBoundedRecord(tx database.ReadTransaction, table, key []byte, limit int) ([]byte, error) {
	value, size, err := journalPrefix(tx, table, key, limit)
	if err != nil {
		return nil, err
	}
	if size > int64(limit) {
		return nil, errors.Join(ErrCorrupt, database.ErrRecordTooLarge)
	}
	return value, nil
}

func journalRecord(tx database.ReadTransaction, table, key []byte) ([]byte, error) {
	// Variable-size public payloads use the transaction's selected caller bound.
	if string(table) == string(issuancePayloadBucket) || string(table) == string(completedCertificateBucket) {
		value, err := tx.Get(table, key)
		if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, errors.Join(ErrCorrupt, err)
		}
		return value, nil
	}
	limit := journalRecordLimit
	switch string(table) {
	case string(metaBucket):
		switch string(key) {
		case string(originKey):
			limit = 255
		case string(sizeKey):
			limit = 8
		case string(rootKey):
			limit = 32
		case string(frontierKey):
			limit = frontierBytes
		case string(publishedKey):
			limit = stateBytes
		case string(pendingKey):
			limit = preparedBytes
		case string(fencedCheckpointKey):
			limit = 2
		}
	case string(intentsBucket):
		limit = 40
	case string(nodesBucket), string(completedSerialBucket):
		limit = 32
	case string(publishedIntervalsBucket), string(landmarkSizesBucket):
		limit = 8
	case string(landmarksBucket):
		limit = landmarkRecordBytes
	case string(acmeOrdersBucket):
		limit = maxACMEOrderRefBytes
	case string(landmarkEffectsBucket):
		limit = 4096
	}
	return journalBoundedRecord(tx, table, key, limit)
}

func journalSeek(tx database.ReadTransaction, table, start []byte, order database.ScanOrder) ([]byte, []byte, error) {
	var key, value []byte
	err := tx.Scan(table, database.ScanOptions{
		Start: start,
		Limit: 1,
		Order: order,
	}, func(k, v []byte) (bool, error) {
		key, value = k, v
		return false, nil
	})
	if err != nil {
		return nil, nil, errors.Join(ErrCorrupt, err)
	}
	return key, value, nil
}
