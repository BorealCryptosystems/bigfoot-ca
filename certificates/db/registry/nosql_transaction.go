// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"io"

	"github.com/smallstep/nosql/database"
)

// transactionalBackend borrows no native handles. The existing registry owner
// retains the nosql store and closes it through the returned backend.
func transactionalBackend(store io.Closer, table []byte, create bool) (backend, error) {
	capable, ok := store.(database.AtomicStore)
	if !ok {
		if err := store.Close(); err != nil {
			return backend{}, uncertainSite("transaction backend close", err)
		}
		return backend{}, ErrStore
	}
	limits := database.TransactionLimits{
		MaxKeyBytes:   maxIndexKey,
		MaxValueBytes: maxRecord,
	}
	adapt := func(tx database.ReadTransaction, writer database.WriteTransaction, action func(transaction) error) error {
		exists, err := tx.TableExists(table)
		if err != nil {
			return ErrStore
		}
		if !exists && create && writer != nil {
			if err := writer.CreateTable(table); err != nil {
				return ErrStore
			}
			exists = true
		}
		if !exists {
			return ErrStore
		}
		return action(transaction{
			get: func(key []byte) ([]byte, error) {
				value, err := tx.Get(table, key)
				if database.IsErrNotFound(err) {
					return nil, ErrMissing
				}
				if err != nil {
					return nil, ErrStore
				}
				return value, nil
			},
			set: func(key, value []byte) error {
				if writer == nil {
					return database.ErrTransactionReadOnly
				}
				return writer.Set(table, key, value)
			},
			walk: func(visit func([]byte, []byte) error) error {
				return walkTransaction(tx, table, visit)
			},
		})
	}
	return backend{
		view: func(action func(transaction) error) error {
			return capable.View(context.Background(), limits, func(tx database.ReadTransaction) error {
				return adapt(tx, nil, action)
			})
		},
		update: func(action func(transaction) error) error {
			return capable.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
				return adapt(tx, tx, action)
			})
		},
		close: store.Close,
	}, nil
}

// walkTransaction keeps one snapshot and one copied row at a time. The
// application visitor runs after Scan returns so it can read related records
// without reentering a nosql scan callback. Start is inclusive: at most two
// rows are inspected to find the successor of the previous key.
func walkTransaction(tx database.ReadTransaction, table []byte, visit func([]byte, []byte) error) error {
	if visit == nil {
		return ErrInvalid
	}
	var previous []byte
	for {
		var key, value []byte
		err := tx.Scan(table, database.ScanOptions{Start: previous, Limit: 2},
			func(current, data []byte) (bool, error) {
				if bytes.Equal(current, previous) {
					return true, nil
				}
				key, value = current, data
				return false, nil
			})
		if err != nil {
			return ErrStore
		}
		if key == nil {
			return nil
		}
		// The visitor owns its arguments and may change them. Keep the cursor's
		// logical position independently of those mutable bytes.
		previous = bytes.Clone(key)
		if err := visit(key, value); err != nil {
			return err
		}
	}
}
