// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var familyTable = []byte("mtc_guard_family")
var familyIdentityKey = []byte("identity")
var familyCurrentKey = []byte("current")

// Family owns the independent guard store for a configured sequence of logs.
// It has one physical owner, with concurrent requests serialized by nosql
// transactions. It never changes the configured CA origin or entry capacity.
// Private RPC mode is fixed at initialization; opening never converts it.
type Family struct {
	db              database.AtomicStore
	layout          logstore.Layout
	firstOrigin     string
	maxReservations uint64
	fenced          bool
}

func guardFamilyTables() ([][]byte, [][]byte) {
	return [][]byte{metaBucket, reservationsBucket}, [][]byte{familyTable}
}

func familyLimits() database.TransactionLimits {
	return database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: effect.MaxPublicSnapshotBytes,
	}
}

// OpenFamily opens or initializes a new guard family, starting at log one.
// firstOrigin is the canonical log-one origin derived from the configured CA
// ID. An existing single-log store is never converted. last is inclusive;
// maxEntries bounds checkpoints, while maxReservations bounds each log's
// reservation count and must cover one checkpoint per entry.
func OpenFamily(path, firstOrigin string, last uint16, maxEntries, maxReservations uint64) (*Family, error) {
	return openFamily(path, firstOrigin, last, maxEntries, maxReservations, false)
}

// OpenFencedFamily selects the existing v2 effect protocol for a new family.
// Owner generations remain common to all logs. Local-protocol stores cannot
// be converted, including when their first journal is still empty.
func OpenFencedFamily(path, firstOrigin string, last uint16, maxEntries, maxReservations uint64) (*Family, error) {
	return openFamily(path, firstOrigin, last, maxEntries, maxReservations, true)
}

func openFamily(path, firstOrigin string, last uint16, maxEntries, maxReservations uint64, fenced bool) (*Family, error) {
	if path == "" || !strings.HasSuffix(firstOrigin, ".1") || last <= 1 ||
		maxEntries == 0 || maxEntries > 1<<48-1 || maxReservations < maxEntries ||
		(checkpoint.State{Origin: firstOrigin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, checkpoint.ErrInvalid
	}
	db, err := openStore(path)
	if err != nil {
		return nil, err
	}
	f := &Family{
		db: db,
		layout: logstore.Layout{
			First:    1,
			Last:     last,
			Capacity: maxEntries,
		},
		firstOrigin:     firstOrigin,
		maxReservations: maxReservations,
		fenced:          fenced,
	}
	limits := familyLimits()
	limits.MaxKeyBytes += 3
	err = db.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
		present, err := tx.TableExists(logstore.LayoutTable())
		if err != nil {
			return err
		}
		if !present {
			// Even empty legacy tables are not a fresh family. Initialization
			// publishes all markers and log-one genesis in this transaction.
			for _, table := range [][]byte{metaBucket, reservationsBucket, familyTable} {
				exists, err := tx.TableExists(table)
				if err != nil {
					return err
				}
				if exists {
					return ErrCorrupt
				}
			}
			perLog, shared := guardFamilyTables()
			if err := logstore.InitializeAtomicLayout(tx, f.layout, perLog, shared); err != nil {
				return err
			}
			if f.fenced {
				if err := effect.InitTransaction(tx); err != nil {
					return err
				}
			}
			if err := tx.Set(familyTable, familyIdentityKey, f.identity()); err != nil {
				return err
			}
			if err := tx.Set(familyTable, familyCurrentKey, []byte{0, 1}); err != nil {
				return err
			}
			return f.scope(tx, tx, 1, func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
				return f.initializeLog(scoped, 1)
			})
		}
		current, err := f.current(tx)
		if err != nil {
			return err
		}
		return f.scope(tx, tx, current, func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			return f.checkLog(scoped, current)
		})
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return f, nil
}

func (f *Family) identity() []byte {
	data := make([]byte, 8, 8+len(f.firstOrigin))
	binary.BigEndian.PutUint64(data, f.maxReservations)
	data = append(data, f.firstOrigin...)
	if f.fenced {
		data = append(data, 0, 2)
	}
	return data
}

func (f *Family) origin(number uint16) string {
	return strings.TrimSuffix(f.firstOrigin, ".1") + "." + strconv.FormatUint(uint64(number), 10)
}

func (f *Family) current(tx database.ReadTransaction) (uint16, error) {
	identity, err := tx.Get(familyTable, familyIdentityKey)
	if err != nil || !bytes.Equal(identity, f.identity()) {
		return 0, errors.Join(ErrCorrupt, err)
	}
	data, err := tx.Get(familyTable, familyCurrentKey)
	if err != nil || len(data) != 2 {
		return 0, errors.Join(ErrCorrupt, err)
	}
	current := binary.BigEndian.Uint16(data)
	if current < f.layout.First || current > f.layout.Last {
		return 0, ErrCorrupt
	}
	return current, nil
}

func (f *Family) scope(read database.ReadTransaction, write database.WriteTransaction, number uint16,
	action func(database.ReadTransaction, database.WriteTransaction) error,
) error {
	perLog, shared := guardFamilyTables()
	return logstore.InAtomicTransaction(f.db, read, write, f.layout, number,
		perLog, shared, familyLimits(), action)
}

func (f *Family) emptyLog(tx database.ReadTransaction) error {
	for _, table := range [][]byte{metaBucket, reservationsBucket} {
		occupied := false
		if err := tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			occupied = true
			return false, nil
		}); err != nil {
			return err
		}
		if occupied {
			return ErrCorrupt
		}
	}
	return nil
}

func (f *Family) initializeLog(tx database.WriteTransaction, number uint16) error {
	if err := f.emptyLog(tx); err != nil {
		return err
	}
	if err := tx.Set(metaBucket, originKey, []byte(f.origin(number))); err != nil {
		return err
	}
	if f.fenced {
		if err := tx.Set(metaBucket, fencedModeKey, []byte{2}); err != nil {
			return err
		}
	}
	return tx.Set(metaBucket, countKey, make([]byte, 8))
}

func (f *Family) checkLog(tx database.ReadTransaction, number uint16) error {
	origin, err := tx.Get(metaBucket, originKey)
	if err != nil || !bytes.Equal(origin, []byte(f.origin(number))) {
		return errors.Join(ErrCorrupt, err)
	}
	count, err := tx.Get(metaBucket, countKey)
	if err != nil || len(count) != 8 || binary.BigEndian.Uint64(count) > f.maxReservations {
		return errors.Join(ErrCorrupt, err)
	}
	return checkGuardMode(tx, f.fenced)
}

// Log returns a borrowed view for the exact configured log number. Selecting
// or reading a future log does not initialize it. Closing the view leaves the
// family open; only Family.Close releases the physical store.
func (f *Family) Log(number uint16) (*Store, error) {
	if f == nil || f.db == nil || number < f.layout.First || number > f.layout.Last {
		return nil, checkpoint.ErrInvalid
	}
	perLog, shared := guardFamilyTables()
	scope, err := logstore.OpenAtomic(context.Background(), f.db, f.layout, number, perLog, shared)
	if err != nil {
		return nil, err
	}
	return &Store{
		db:              scope,
		origin:          f.origin(number),
		maxReservations: f.maxReservations,
		family:          f,
		number:          number,
	}, nil
}

func (f *Family) Close() error {
	if f == nil || f.db == nil {
		return nil
	}
	return f.db.Close()
}
