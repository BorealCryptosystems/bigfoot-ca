// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// LocalJournalTables returns independent names of the tables scoped to one
// local log. The owner must confine every table to the same logical log.
func LocalJournalTables() [][]byte {
	tables := [][]byte{
		metaBucket, entriesBucket, intentsBucket, nodesBucket,
		publishedIntervalsBucket, issuancePayloadBucket,
		completedCertificateBucket, completedSerialBucket,
		acmeOrdersBucket, landmarksBucket, landmarkSizesBucket,
	}
	for i := range tables {
		tables[i] = bytes.Clone(tables[i])
	}
	return tables
}

// InitializeLocalTransaction initializes an empty, already scoped log inside
// its owner's transaction. The owner must propagate an error to roll back
// genesis together with its catalog. Existing records are never overwritten.
func InitializeLocalTransaction(tx database.WriteTransaction, origin string, maxEntries uint64) error {
	if tx == nil || maxEntries == 0 || maxEntries > merkle.MaxTreeSize ||
		(checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}).Validate() != nil {
		return checkpoint.ErrInvalid
	}
	for _, table := range LocalJournalTables() {
		if err := tx.CreateTable(table); err != nil {
			return err
		}
		occupied := false
		if err := tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			occupied = true
			return false, nil
		}); err != nil {
			return err
		}
		if occupied {
			return ErrConflict
		}
	}
	j := &Journal{origin: origin, maxEntries: maxEntries}
	return j.initializeTransaction(tx)
}

type borrowedStore struct{ database.AtomicStore }

func (borrowedStore) Close() error { return nil }

// CheckEmptyLocal verifies an exact local genesis, including absence of
// pending work and entry-associated records. It does not initialize or repair.
// A family uses it only to recognize a genesis prepared before interruption.
func (j *Journal) CheckEmptyLocal() error {
	if j == nil {
		return ErrCorrupt
	}
	return j.read(func(tx database.ReadTransaction) error {
		state, err := readState(tx)
		if err != nil || state.Origin != j.origin || state.Size != 0 || state.Root != merkle.EmptyHash() {
			return errors.Join(ErrCorrupt, err)
		}
		allowed := map[string]bool{
			string(originKey):    true,
			string(domainKey):    true,
			string(sizeKey):      true,
			string(rootKey):      true,
			string(frontierKey):  true,
			string(publishedKey): true,
		}
		for _, table := range LocalJournalTables() {
			if err := tx.Scan(table, database.ScanOptions{Limit: len(allowed) + 1}, func(key, value []byte) (bool, error) {
				if !bytes.Equal(table, metaBucket) || !allowed[string(key)] {
					return false, ErrConflict
				}
				if bytes.Equal(key, frontierKey) && !bytes.Equal(value, make([]byte, frontierBytes)) {
					return false, ErrCorrupt
				}
				if bytes.Equal(key, publishedKey) {
					var expected [40]byte
					hash := merkle.EmptyHash()
					copy(expected[8:], hash[:])
					if !bytes.Equal(value, expected[:]) {
						return false, ErrCorrupt
					}
				}
				return true, nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// OpenBorrowedLocal opens an initialized, scoped local log without writing.
// Close never closes the physical owner. The owner must serialize mutation
// through one Journal per active log; this function grants no process lease.
// Fenced checkpoints require their separate owning engine and are refused.
func OpenBorrowedLocal(store database.AtomicStore, origin string, maxEntries uint64) (*Journal, error) {
	if store == nil || maxEntries == 0 || maxEntries > merkle.MaxTreeSize ||
		(checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, checkpoint.ErrInvalid
	}
	j := &Journal{db: borrowedStore{store}, origin: origin, maxEntries: maxEntries}
	err := j.read(func(tx database.ReadTransaction) error {
		if err := requireJournalTables(tx, LocalJournalTables()...); err != nil {
			return err
		}
		state, err := readState(tx)
		if err != nil || state.Origin != origin || state.Size > maxEntries {
			return errors.Join(ErrCorrupt, err)
		}
		domain, err := journalBoundedRecord(tx, metaBucket, domainKey, domainRecordBytes)
		if err != nil {
			return err
		}
		j.domain, err = parseJournalDomain(domain, origin)
		if err != nil {
			return err
		}
		published, err := journalRecord(tx, metaBucket, publishedKey)
		if err != nil || len(published) != 8+32 {
			return errors.Join(ErrCorrupt, err)
		}
		marker, err := journalRecord(tx, metaBucket, fencedCheckpointKey)
		if err != nil || marker != nil {
			return errors.Join(ErrConflict, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return j, nil
}
