// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
)

var ErrFamilyLandmarkRequired = errors.New("mtc ledger: use the family landmark allocator")

// FamilyLandmarkOptions applies to the whole CA. MaxActive is the count of
// unexpired landmarks across all journals; MaxScanEntries bounds the entries
// inspected for a single new landmark. Cadence is rounded up to Unix seconds,
// the precision of persisted landmark allocation times.
type FamilyLandmarkOptions struct {
	Cadence        time.Duration
	MaxLifetime    time.Duration
	MaxScanEntries uint64
	MaxActive      int
}

func (options FamilyLandmarkOptions) Validate() error {
	if options.Cadence < time.Second || options.MaxLifetime < time.Second ||
		options.MaxScanEntries == 0 || options.MaxActive <= 0 {
		return ErrCorrupt
	}
	return nil
}

// BindLandmarkManager binds the existing supervisor to the family, not to
// each journal. This is an in-process lifetime guard, not a persistent lease.
func (f *NoSQLFamily) BindLandmarkManager() bool {
	return f != nil && f.store != nil && f.landmarkBound.CompareAndSwap(false, true)
}

// AllocateLandmark makes at most one allocation. The oldest closed journal
// awaiting its final landmark has priority over the current journal. The
// allocation, shared expiry index, pending-final removal and global cadence
// commit atomically. No uncertain write is repeated or converted to success.
// The ordinary journal APIs refuse family allocation to prevent bypassing the
// shared limit. Reads and completion of already allocated landmarks continue.
func (f *NoSQLFamily) AllocateLandmark(ctx context.Context, now time.Time, options FamilyLandmarkOptions, expiry EntryExpiry) (FamilyLandmark, error) {
	if f == nil || f.fenced {
		return FamilyLandmark{}, ErrConflict
	}
	return f.allocateLandmark(ctx, now, options, expiry, nil)
}

// AllocateLandmarkFenced retains the global family budget and atomic allocation,
// while checking the exact journal's confirmed checkpoint through its owner.
func (f *NoSQLFamily) AllocateLandmarkFenced(ctx context.Context, now time.Time, options FamilyLandmarkOptions,
	expiry EntryExpiry, selectEffects func(uint16) (effect.Claimer, error),
) (FamilyLandmark, error) {
	if f == nil || !f.fenced || selectEffects == nil {
		return FamilyLandmark{}, ErrConflict
	}
	return f.allocateLandmark(ctx, now, options, expiry, selectEffects)
}

func (f *NoSQLFamily) allocateLandmark(ctx context.Context, now time.Time, options FamilyLandmarkOptions,
	expiry EntryExpiry, selectEffects func(uint16) (effect.Claimer, error),
) (FamilyLandmark, error) {
	if now.IsZero() || now.Unix() <= 0 || expiry == nil || options.Validate() != nil {
		return FamilyLandmark{}, ErrCorrupt
	}
	catalog, raw, err := f.read(ctx)
	if err != nil {
		return FamilyLandmark{}, err
	}
	cadenceSeconds := uint64((options.Cadence-1)/time.Second) + 1
	if catalog.lastLandmark != 0 && (uint64(now.Unix()) <= catalog.lastLandmark ||
		uint64(now.Unix())-catalog.lastLandmark < cadenceSeconds) {
		return FamilyLandmark{}, ErrLandmarkPending
	}
	number, pending, err := f.pendingFinalLandmark(ctx)
	if err != nil {
		return FamilyLandmark{}, err
	}
	if number >= catalog.current && number != 0 {
		return FamilyLandmark{}, ErrConflict
	}
	closed := number != 0
	if !closed {
		number = catalog.current
	}
	journal, err := f.Journal(ctx, number, database.MaxBoundedGetValueBytes, database.MaxBoundedGetValueBytes)
	if err != nil {
		return FamilyLandmark{}, err
	}
	var effects effect.Claimer
	if selectEffects != nil {
		effects, err = selectEffects(number)
		if err != nil {
			return FamilyLandmark{}, err
		}
	}
	proposal, err := journal.proposeNoSQLLandmark(now, options.Cadence, options.MaxLifetime,
		options.MaxScanEntries, func(entry []byte) (int64, error) {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			return expiry(entry)
		}, effects)
	if err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return FamilyLandmark{}, errors.Join(err, canceled)
		}
		if closed && errors.Is(err, ErrLandmarkPending) {
			// A closed journal was published at capacity before entering the
			// queue. Its allocation removes that entry in the same transaction.
			// Only a concurrent catalog change can make this a normal race;
			// otherwise an inconsistent queue must not look like idle work.
			_, current, readErr := f.read(ctx)
			if readErr != nil {
				return FamilyLandmark{}, readErr
			}
			if !bytes.Equal(raw, current) {
				return FamilyLandmark{}, database.ErrTransactionConflict
			}
			return FamilyLandmark{}, ErrCorrupt
		}
		return FamilyLandmark{}, err
	}
	if closed && proposal.Next.Size != f.config.Capacity {
		return FamilyLandmark{}, ErrCorrupt
	}
	if err := f.requireLandmarkBudget(ctx, now, options.MaxActive); err != nil {
		return FamilyLandmark{}, err
	}
	tx := noSQLLandmarkUpdate(proposal)
	tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, raw)
	domain, err := journalDomainRecord(journal.origin, f.identity.Domain)
	if err != nil {
		return FamilyLandmark{}, err
	}
	tx.Cmp(noSQLJournalTable, domainKey, domain)
	key := activeLandmarkKey(number, proposal.Next)
	encoded := encodeLandmark(proposal.Next)
	tx.Cmp(noSQLFamilyLandmarks, key, nil)
	tx.Set(noSQLFamilyLandmarks, key, encoded[:])
	if closed {
		tx.Cmp(noSQLFamilyLandmarks, finalLandmarkKey(number), pending)
		tx.Del(noSQLFamilyLandmarks, finalLandmarkKey(number))
	}
	catalog.lastLandmark = uint64(proposal.Next.AllocatedAt)
	tx.Set(noSQLFamilyTable, noSQLFamilyKey, f.config.encode(catalog))
	scope, err := f.scope(ctx, number)
	if err != nil {
		return FamilyLandmark{}, err
	}
	if err := scope.UpdateContext(ctx, tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
			return FamilyLandmark{}, err
		}
		return FamilyLandmark{}, errors.Join(ErrUncertain, err)
	}
	return FamilyLandmark{LogNumber: number, Landmark: proposal.Next}, nil
}
