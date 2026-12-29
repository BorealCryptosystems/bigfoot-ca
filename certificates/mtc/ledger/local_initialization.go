// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

func (j *Journal) initializeTransaction(tx database.WriteTransaction) error {
	meta, err := createJournalTable(tx, metaBucket)
	if err != nil {
		return err
	}
	if _, err = createJournalTable(tx, entriesBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, intentsBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, nodesBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, publishedIntervalsBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, issuancePayloadBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, completedCertificateBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, completedSerialBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, acmeOrdersBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, landmarksBucket); err != nil {
		return err
	}
	if _, err = createJournalTable(tx, landmarkSizesBucket); err != nil {
		return err
	}
	old, oldErr := journalRecord(tx, meta, originKey)
	if oldErr != nil {
		return oldErr
	}
	if old != nil && !bytes.Equal(old, []byte(j.origin)) {
		return ErrConflict
	}
	if old == nil {
		previousDomain, err := journalBoundedRecord(tx, meta, domainKey, domainRecordBytes)
		if err != nil || previousDomain != nil {
			return errors.Join(ErrCorrupt, err)
		}
		domain, err := newJournalDomain(j.origin)
		if err != nil {
			return err
		}
		if err = tx.Set(meta, domainKey, domain); err != nil {
			return err
		}
		j.domain, err = parseJournalDomain(domain, j.origin)
		if err != nil {
			return err
		}
		if err = tx.Set(meta, originKey, []byte(j.origin)); err != nil {
			return err
		}
		if err = tx.Set(meta, sizeKey, make([]byte, 8)); err != nil {
			return err
		}
		if err = tx.Set(meta, frontierKey, make([]byte, frontierBytes)); err != nil {
			return err
		}
		root := merkle.EmptyHash()
		if err := tx.Set(meta, rootKey, root[:]); err != nil {
			return err
		}
		var empty [8 + 32]byte
		copy(empty[8:], root[:])
		return tx.Set(meta, publishedKey, empty[:])
	}
	domain, err := journalBoundedRecord(tx, meta, domainKey, domainRecordBytes)
	if err != nil {
		return err
	}
	j.domain, err = parseJournalDomain(domain, j.origin)
	if err != nil {
		return err
	}
	_, err = readState(tx)
	if err != nil {
		return err
	}
	publishedRecord, publishedRecordErr := journalRecord(tx, meta, publishedKey)
	if publishedRecordErr != nil {
		return publishedRecordErr
	}
	if len(publishedRecord) != 8+32 {
		return ErrCorrupt
	}
	fencedCheckpointRecord, fencedCheckpointRecordErr := journalRecord(tx, meta, fencedCheckpointKey)
	if fencedCheckpointRecordErr != nil {
		return fencedCheckpointRecordErr
	}
	if marker := fencedCheckpointRecord; marker != nil {
		if !bytes.Equal(marker, []byte("v2")) {
			return ErrCorrupt
		}
		j.checkpointFenced.Store(true)
		j.checkpointFencedReady.Store(true)
	}
	return nil
}
