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
		return action(databaseTransaction(tx, writer, table))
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

// walkTransaction reads a bounded page from one snapshot before invoking
// application code. Visitors may perform related reads or update a head,
// which is forbidden inside a NoSQL scan callback. A nil prefix is a full
// inventory. All other scans apply their bounds in the storage engine.
func walkTransaction(tx database.ReadTransaction, table, prefix []byte, visit func([]byte, []byte) error) error {
	if visit == nil {
		return ErrInvalid
	}
	first := bytes.Clone(prefix)
	last := bytes.Clone(first)
	for len(last) > 0 && last[len(last)-1] == 0xff {
		last = last[:len(last)-1]
	}
	if len(last) > 0 {
		last[len(last)-1]++
	}
	const pageRows = 128
	const pageBytes = 1 << 20
	type row struct{ key, value []byte }
	page := make([]row, 0, pageRows)
	var cursor []byte
	for {
		size := 0
		full := false
		options := database.ScanOptions{First: first, Last: last, Start: cursor, Limit: pageRows + 1}
		err := tx.Scan(table, options, func(k, v []byte) (bool, error) {
			// Start is inclusive. The previous row need not still exist.
			if cursor != nil && bytes.Equal(k, cursor) {
				return true, nil
			}
			if len(k) == 0 || !bytes.HasPrefix(k, first) {
				return false, ErrStore
			}
			page = append(page, row{k, v})
			size += len(k) + len(v)
			full = len(page) == pageRows || size >= pageBytes
			return !full, nil
		})
		if err != nil {
			return ErrStore
		}
		if full {
			cursor = bytes.Clone(page[len(page)-1].key)
		}
		for _, item := range page {
			if err := visit(item.key, item.value); err != nil {
				return err
			}
		}
		if !full {
			return nil
		}
		clear(page)
		page = page[:0]
	}
}
