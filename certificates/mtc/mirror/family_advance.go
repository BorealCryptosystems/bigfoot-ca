// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

// advance runs under the family's mutation lock. Ledger genesis precedes the
// state catalog; no entries are appended before that catalog is committed.
// An interrupted preparation can only reuse an exact empty genesis. It never
// reconstructs missing signed history or coordinates another process.
func (f *Family) advance(previous, next uint16) error {
	if err := f.checkFullPredecessor(previous); err != nil {
		return err
	}
	prepared := false
	err := f.logs.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return f.scope(f.logs, tx, tx, next, ledger.LocalJournalTables(), func(scoped database.ReadTransaction, write database.WriteTransaction) error {
			_, err := scoped.Get(metaBucket, originKey)
			if err == nil {
				prepared = true
				return nil
			}
			if !database.IsErrNotFound(err) {
				return err
			}
			return ledger.InitializeLocalTransaction(write, f.origin(next), f.layout.Capacity)
		})
	})
	if err != nil {
		return err
	}
	if prepared {
		log, err := f.openLog(next)
		if err != nil {
			return err
		}
		if err := log.CheckEmptyLocal(); err != nil {
			return err
		}
	}
	return f.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		// The family owns this handle; retaining the catalog comparison also
		// detects malformed or unexpectedly changed state before publication.
		actual, err := tx.Get(mirrorFamilyTable, familyCurrentKey)
		if err != nil || len(actual) != 2 || actual[0] != byte(previous>>8) || actual[1] != byte(previous) {
			return errors.Join(ErrReplica, err)
		}
		return f.initializeState(tx, next)
	})
}

// Check the predecessor before reserving a new journal effect. A rejected
// target must not leave a pending receipt that prevents valid current work.
func (f *Family) checkFullPredecessor(previous uint16) error {
	r, err := f.openReplica(previous, false)
	if err != nil {
		return err
	}
	state, err := r.State()
	if err != nil || state.Size != f.layout.Capacity {
		return errors.Join(ErrReplica, err)
	}
	if _, err := r.CheckpointNote(); err != nil {
		return err
	}
	head, err := r.log.State()
	if err != nil || head != state {
		return errors.Join(ErrReplica, err)
	}
	if err := r.read(func(tx database.ReadTransaction) error {
		pending, err := mirrorRecord(tx, metaBucket, pendingKey)
		if err != nil || pending != nil {
			return errors.Join(ErrReplica, err)
		}
		return nil
	}); err != nil {
		return err
	}
	return nil
}
