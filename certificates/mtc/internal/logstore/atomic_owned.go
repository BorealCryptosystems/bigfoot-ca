// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"
)

// InAtomicTransaction selects a log inside the owner's existing transaction.
// It lets the owner publish the layout, role, genesis and current log in one
// commit. The physical transaction must allow logical key length plus three
// prefix bytes. The callback must not open another transaction; its error
// must be returned by the owner to prevent commit. The view expires on return.
func InAtomicTransaction(owner database.AtomicStore, read database.ReadTransaction,
	write database.WriteTransaction, layout Layout, number uint16,
	perLog, shared [][]byte, limits database.TransactionLimits,
	action func(database.ReadTransaction, database.WriteTransaction) error,
) error {
	if read == nil || action == nil || limits.Validate() != nil ||
		limits.MaxKeyBytes > maxLogicalKeyBytes {
		return ErrScope
	}
	encoded, err := layout.encode()
	if err != nil || number < layout.First || number > layout.Last {
		return ErrScope
	}
	actual, err := read.Get(layoutTable, layoutKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, encoded) {
		return ErrScope
	}
	scope, err := newAtomic(owner, number, perLog, shared)
	if err != nil {
		return err
	}
	tx := &atomicTransaction{
		scope:  scope,
		read:   read,
		write:  write,
		limits: limits,
		active: true,
	}
	defer func() { tx.active = false }()
	var writable database.WriteTransaction
	if write != nil {
		writable = tx
	}
	err = action(tx, writable)
	return errors.Join(err, tx.err)
}
