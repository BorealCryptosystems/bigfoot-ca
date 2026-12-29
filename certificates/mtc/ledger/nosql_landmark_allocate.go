// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type noSQLLandmarkAuthority interface {
	SharesJournalStore(database.DB) bool
	LatestConfirmedCheckpoint() (checkpoint.State, bool, error)
}

func (j *NoSQLJournal) proposeNoSQLLandmark(now time.Time,
	cadence, maxLifetime time.Duration, maxScanEntries uint64,
	expiry EntryExpiry, effects effect.Claimer,
) (landmarkProposal, error) {
	if j == nil || j.db == nil ||
		(j.fenced && (nilNoSQLDependency(effects) ||
			effects.Generation() == 0)) ||
		(!j.fenced && !nilNoSQLDependency(effects)) ||
		now.IsZero() || now.Unix() <= 0 ||
		cadence < time.Second || maxLifetime < time.Second ||
		maxScanEntries == 0 || expiry == nil {
		return landmarkProposal{}, ErrCorrupt
	}
	previous, err := j.latestLandmark()
	if err != nil {
		return landmarkProposal{}, err
	}
	published, err := j.Published()
	if err != nil {
		return landmarkProposal{}, err
	}
	if published.Size <= previous.Size {
		return landmarkProposal{}, ErrLandmarkPending
	}
	if published.Size-previous.Size > maxScanEntries {
		return landmarkProposal{}, ErrLimit
	}
	if j.fenced {
		authority, ok := effects.(noSQLLandmarkAuthority)
		if !ok || !authority.SharesJournalStore(j.db) {
			return landmarkProposal{}, ErrConflict
		}
		confirmed, found, err := authority.LatestConfirmedCheckpoint()
		if err != nil {
			return landmarkProposal{}, err
		}
		if !found || confirmed != published {
			return landmarkProposal{}, ErrLandmarkPending
		}
	}
	if previous.Number > 0 &&
		now.Unix()-previous.AllocatedAt < int64(cadence/time.Second) {
		return landmarkProposal{}, ErrLandmarkPending
	}
	if previous.Number >= merkle.MaxTreeSize {
		return landmarkProposal{}, ErrLimit
	}
	maxExpiry := now.Add(maxLifetime).Unix()
	if maxExpiry <= now.Unix() {
		return landmarkProposal{}, ErrCorrupt
	}
	if previous.Expires > maxExpiry {
		maxExpiry = previous.Expires
	}
	for index := previous.Size; index < published.Size; index++ {
		entry, err := j.Entry(index)
		if err != nil {
			return landmarkProposal{}, err
		}
		end, err := expiry(entry)
		if err != nil || end < 0 {
			return landmarkProposal{}, errors.Join(ErrCorrupt, err)
		}
		if end > maxExpiry {
			maxExpiry = end
		}
	}
	return landmarkProposal{
		Previous:  previous,
		Published: published,
		Next: Landmark{
			Number:      previous.Number + 1,
			Size:        published.Size,
			Expires:     maxExpiry,
			AllocatedAt: now.Unix(),
		},
	}, nil
}

func (j *NoSQLJournal) noSQLLandmarkCommitted(next Landmark) (
	bool, error,
) {
	wire, found, err := j.readValue(noSQLIndexKey('l', next.Number),
		landmarkRecordBytes)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	stored, err := decodeLandmark(next.Number, wire)
	if err != nil {
		return false, err
	}
	if stored != next {
		return false, ErrConflict
	}
	number, found, err := j.readValue(noSQLIndexKey('x', next.Size), 8)
	if err != nil || !found || len(number) != 8 ||
		binary.BigEndian.Uint64(number) != next.Number {
		return false, errors.Join(err, ErrCorrupt)
	}
	latest, err := j.latestLandmark()
	if err != nil || latest.Number < next.Number ||
		latest.Size < next.Size || latest.Expires < next.Expires {
		return false, errors.Join(err, ErrCorrupt)
	}
	return true, nil
}

// AllocateLandmark records one landmark for the local published tree.
func (j *NoSQLJournal) AllocateLandmark(now time.Time,
	cadence, maxLifetime time.Duration, expiry EntryExpiry,
) (Landmark, error) {
	if j == nil || j.db == nil || j.fenced {
		return Landmark{}, ErrConflict
	}
	if j.family != nil {
		return Landmark{}, ErrFamilyLandmarkRequired
	}
	proposal, err := j.proposeNoSQLLandmark(now, cadence,
		maxLifetime, j.maxEntries, expiry, nil)
	if err != nil {
		return Landmark{}, err
	}
	_, committed, err := j.allocateNoSQLLandmark(proposal)
	if !committed {
		return Landmark{}, err
	}
	return proposal.Next, nil
}

// AllocateLandmarkFenced commits one local allocation after the exact
// checkpoint has been confirmed in authority SQL. No HSM or remote effect is
// performed: the fenced CAS transaction is the allocation's only effect.
func (j *NoSQLJournal) AllocateLandmarkFenced(now time.Time,
	cadence, maxLifetime time.Duration, maxScanEntries uint64,
	expiry EntryExpiry, effects effect.Claimer,
) (Landmark, bool, error) {
	if j != nil && j.family != nil {
		return Landmark{}, false, ErrFamilyLandmarkRequired
	}
	proposal, err := j.proposeNoSQLLandmark(now, cadence,
		maxLifetime, maxScanEntries, expiry, effects)
	if err != nil {
		return Landmark{}, false, err
	}
	return j.allocateNoSQLLandmark(proposal)
}

func (j *NoSQLJournal) allocateNoSQLLandmark(
	proposal landmarkProposal,
) (Landmark, bool, error) {
	tx := noSQLLandmarkUpdate(proposal)
	if err := j.db.Update(tx); err != nil {
		committed, readErr := j.noSQLLandmarkCommitted(proposal.Next)
		if readErr == nil && committed {
			return proposal.Next, true, nil
		}
		if readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return Landmark{}, false, ErrConflict
		}
		return Landmark{}, false,
			errors.Join(ErrUncertain, err, readErr)
	}
	return proposal.Next, true, nil
}

// The family allocator adds its catalog and budget predicates to these same
// journal operations before executing one transaction on the existing owner.
func noSQLLandmarkUpdate(proposal landmarkProposal) *database.Tx {
	latestWire := noSQLIndexKey('l', proposal.Previous.Number)
	previous := encodeLandmark(proposal.Previous)
	priorNumber := latestWire[1:]
	nextNumber := noSQLIndexKey('l', proposal.Next.Number)
	nextSize := noSQLIndexKey('x', proposal.Next.Size)
	next := encodeLandmark(proposal.Next)
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, noSQLLandmarkLatestKey, priorNumber)
	tx.Cmp(noSQLJournalTable,
		noSQLIndexKey('l', proposal.Previous.Number), previous[:])
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey,
		encodeNoSQLPublished(proposal.Published))
	tx.Cmp(noSQLJournalTable, nextNumber, nil)
	tx.Cmp(noSQLJournalTable, nextSize, nil)
	tx.Set(noSQLJournalTable, nextNumber, next[:])
	tx.Set(noSQLJournalTable, nextSize, nextNumber[1:])
	tx.Set(noSQLJournalTable, noSQLLandmarkLatestKey, nextNumber[1:])
	return tx
}
