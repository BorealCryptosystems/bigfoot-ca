// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"

	"github.com/smallstep/nosql/database"
)

type atomicTransaction struct {
	scope  *Atomic
	read   database.ReadTransaction
	write  database.WriteTransaction
	limits database.TransactionLimits
	active bool
	err    error
}

func (tx *atomicTransaction) failed(err error) error {
	if tx.err == nil {
		tx.err = err
	}
	return err
}

func (tx *atomicTransaction) table(table []byte) (bool, error) {
	if !tx.active {
		return false, database.ErrTransactionClosed
	}
	if tx.err != nil {
		return false, tx.err
	}
	scoped, found := tx.scope.tables[string(table)]
	if !found {
		return false, tx.failed(ErrScope)
	}
	return scoped, nil
}

func (tx *atomicTransaction) key(table, key []byte) ([]byte, error) {
	scoped, err := tx.table(table)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 || len(key) > tx.limits.MaxKeyBytes {
		return nil, tx.failed(ErrScope)
	}
	if !scoped {
		return bytes.Clone(key), nil
	}
	return append(bytes.Clone(tx.scope.prefix[:]), key...), nil
}

func (tx *atomicTransaction) TableExists(table []byte) (bool, error) {
	if _, err := tx.table(table); err != nil {
		return false, err
	}
	return tx.read.TableExists(table)
}

func (tx *atomicTransaction) Get(table, key []byte) ([]byte, error) {
	physical, err := tx.key(table, key)
	if err != nil {
		return nil, err
	}
	return tx.read.Get(table, physical)
}

func (tx *atomicTransaction) GetPrefix(table, key []byte, maxBytes int) ([]byte, int64, error) {
	physical, err := tx.key(table, key)
	if err != nil {
		return nil, 0, err
	}
	return tx.read.GetPrefix(table, physical, maxBytes)
}

// CreateTable only acknowledges a table already created by the owner. A view
// never changes the global schema when another log is selected.
func (tx *atomicTransaction) CreateTable(table []byte) error {
	if _, err := tx.table(table); err != nil {
		return err
	}
	if tx.write == nil {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	found, err := tx.TableExists(table)
	if err != nil {
		return err
	}
	if !found {
		return tx.failed(database.ErrTableNotFound)
	}
	return nil
}

func (tx *atomicTransaction) Set(table, key, value []byte) error {
	physical, err := tx.key(table, key)
	if err != nil {
		return err
	}
	if tx.write == nil {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	return tx.write.Set(table, physical, value)
}

func (tx *atomicTransaction) Del(table, key []byte) error {
	physical, err := tx.key(table, key)
	if err != nil {
		return err
	}
	if tx.write == nil {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	return tx.write.Del(table, physical)
}

func (tx *atomicTransaction) Scan(table []byte, options database.ScanOptions,
	visit func([]byte, []byte) (bool, error),
) error {
	scoped, err := tx.table(table)
	if err != nil {
		return err
	}
	if visit == nil || options.Validate(tx.limits.MaxKeyBytes) != nil {
		return tx.failed(database.ErrInvalidTransaction)
	}
	physical := options
	if scoped {
		physical.First = append(bytes.Clone(tx.scope.prefix[:]), options.First...)
		physical.Last = prefixEnd(tx.scope.prefix[:])
		if len(options.Last) != 0 {
			physical.Last = append(bytes.Clone(tx.scope.prefix[:]), options.Last...)
		}
		if len(options.Start) != 0 {
			physical.Start = append(bytes.Clone(tx.scope.prefix[:]), options.Start...)
		}
	}
	return tx.read.Scan(table, physical, func(key, value []byte) (bool, error) {
		if scoped {
			if !bytes.HasPrefix(key, tx.scope.prefix[:]) {
				return false, tx.failed(ErrScope)
			}
			key = key[prefixBytes:]
		}
		if len(key) == 0 || len(key) > tx.limits.MaxKeyBytes {
			return false, tx.failed(ErrScope)
		}
		return visit(key, value)
	})
}
