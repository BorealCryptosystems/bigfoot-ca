// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// AppendAuthenticatedPackage atomically appends a bounded package that the
// caller has already authenticated against a signed containing checkpoint.
// The package proof remains the mirror's responsibility, at its trust boundary.
func (j *Journal) AppendAuthenticatedPackage(records []Record) error {
	if j == nil || j.db == nil || len(records) == 0 || len(records) > 256 {
		return checkpoint.ErrInvalid
	}
	var candidate checkpoint.Candidate
	err := j.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		previous, err := readState(tx)
		if err != nil {
			return err
		}
		if previous.Size > j.maxEntries || uint64(len(records)) > j.maxEntries-previous.Size {
			return ErrLimit
		}
		frontierRecord, frontierRecordErr := journalRecord(tx, meta, frontierKey)
		if frontierRecordErr != nil {
			return frontierRecordErr
		}
		frontier := append([]byte(nil), frontierRecord...)
		var root merkle.Hash
		for i, record := range records {
			root, _ = addToFrontier(previous.Size+uint64(i), frontier, record.Wire)
		}
		candidate = checkpoint.Candidate{
			State: checkpoint.State{
				Origin: j.origin, Size: previous.Size + uint64(len(records)),
				Root: root,
			},
			PreviousSize: previous.Size,
			PreviousRoot: previous.Root,
		}
		return nil
	})
	if err != nil {
		return err
	}
	return j.AppendBatch(records, candidate)
}
