// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
)

// readStoredProtocol is used only by offline inspection and explicit signer
// replacement. Runtime opens select their protocol explicitly. This read never
// changes a marker or converts a store; the full identity is checked on open.
func (f *Family) readStoredProtocol() error {
	return f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		mode, err := mirrorRecord(tx, metaBucket, fencedModeKey)
		if err != nil {
			return err
		}
		if mode == nil {
			f.fenced = false
			return nil
		}
		if len(mode) != 1 || mode[0] != 2 {
			return ErrReplica
		}
		f.fenced = true
		return nil
	})
}

// FencedProtocol validates and reports the family's immutable private mode.
func (f *Family) FencedProtocol() (bool, error) {
	if f == nil || f.state == nil {
		return false, ErrReplica
	}
	_, err := f.current()
	return f.fenced, err
}

func (r *Replica) readEffectScope(action func(database.ReadTransaction, database.ReadTransaction) error) error {
	if r.family == nil {
		return r.read(func(tx database.ReadTransaction) error { return action(tx, tx) })
	}
	f := r.family
	if !f.fenced {
		return ErrReplica
	}
	return f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		if _, err := f.readCurrent(tx); err != nil {
			return err
		}
		return f.scope(f.state, tx, nil, r.number, mirrorFamilyTables(), func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			return action(scoped, tx)
		})
	})
}

func (r *Replica) writeEffectScope(action func(database.WriteTransaction, database.WriteTransaction) error) error {
	if r.family == nil {
		return r.write(func(tx database.WriteTransaction) error { return action(tx, tx) })
	}
	f := r.family
	if !f.fenced || r.readOnly {
		return ErrReplica
	}
	return f.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		if _, err := f.readCurrent(tx); err != nil {
			return err
		}
		return f.scope(f.state, tx, tx, r.number, mirrorFamilyTables(), func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
			return action(scoped, tx)
		})
	})
}

func (r *Replica) beginEffect(tx database.WriteTransaction, claim effect.Claim) (effect.Result, bool, error) {
	if r.family != nil {
		return effect.BeginFamilyTransaction(tx, r.number, claim)
	}
	return effect.BeginTransaction(tx, claim)
}

func (r *Replica) lookupEffect(tx database.ReadTransaction, id [32]byte) (effect.Result, bool, error) {
	if r.family != nil {
		return effect.LookupFamilyTransaction(tx, r.number, id)
	}
	return effect.LookupTransaction(tx, id)
}

func (r *Replica) readPublicSnapshot(tx database.ReadTransaction) (effect.PublicSnapshot, bool, error) {
	if r.family != nil {
		return effect.ReadFamilyPublicSnapshotTransaction(tx, r.number)
	}
	return effect.ReadPublicSnapshotTransaction(tx)
}
