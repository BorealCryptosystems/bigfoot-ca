// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
)

// StartClassicSQLFinalizer registers this CA process before its ACME listener
// can accept a v3 signing request. Reload reuses the same store and owner.
func (db *DB) StartClassicSQLFinalizer(ctx context.Context, label string) error {
	if db == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("classic SQL finalizer is unavailable")
	}
	db.classicSQLRuntimeMu.Lock()
	defer db.classicSQLRuntimeMu.Unlock()
	active, err := db.orderV3Active()
	if err != nil || !active || !db.sqlShared {
		return err
	}
	if db.classicSQLRuntimeOwner.ID != "" {
		return db.CheckClassicSQLBarrier(ctx)
	}
	owner, err := db.RegisterClassicSQLFinalizer(ctx, label)
	if err != nil {
		return err
	}
	db.classicSQLRuntimeOwner = owner
	return nil
}

// ClassicSQLRuntimeOwner returns the process capability held by the CA, never
// one supplied by an ACME request. A missing capability fails issuance closed.
func (db *DB) ClassicSQLRuntimeOwner() (ClassicSQLFinalizerOwner, error) {
	if db == nil {
		return ClassicSQLFinalizerOwner{}, errors.New("classic SQL finalizer is unavailable")
	}
	db.classicSQLRuntimeMu.Lock()
	defer db.classicSQLRuntimeMu.Unlock()
	if db.classicSQLRuntimeOwner.ID == "" {
		return ClassicSQLFinalizerOwner{}, errors.New("classic SQL finalizer is not registered")
	}
	return db.classicSQLRuntimeOwner, nil
}

// ClassicSQLFinalizerRegistered reports whether shutdown must preserve the
// database after an incomplete listener drain.
func (db *DB) ClassicSQLFinalizerRegistered() bool {
	if db == nil {
		return false
	}
	db.classicSQLRuntimeMu.Lock()
	defer db.classicSQLRuntimeMu.Unlock()
	return db.classicSQLRuntimeOwner.ID != ""
}

// StopClassicSQLFinalizer retires the capability only after listeners have
// drained. An uncertain retirement leaves its state intact for diagnosis.
func (db *DB) StopClassicSQLFinalizer(ctx context.Context) error {
	if db == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("classic SQL finalizer retirement is unavailable")
	}
	db.classicSQLRuntimeMu.Lock()
	defer db.classicSQLRuntimeMu.Unlock()
	if db.classicSQLRuntimeOwner.ID == "" {
		return nil
	}
	if err := db.UnregisterClassicSQLFinalizer(ctx,
		db.classicSQLRuntimeOwner); err != nil {
		return err
	}
	db.classicSQLRuntimeOwner = ClassicSQLFinalizerOwner{}
	return nil
}

// ClassicSQLV3Active distinguishes the v3 transaction protocol from older
// storage while migration remains closed.
func (db *DB) ClassicSQLV3Active() (bool, error) {
	if db == nil || !db.sqlShared {
		return false, nil
	}
	return db.orderV3Active()
}
