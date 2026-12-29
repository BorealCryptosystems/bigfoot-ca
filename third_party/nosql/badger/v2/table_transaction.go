//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"

	"github.com/dgraph-io/badger/v2"
)

// Table deletion participates in the caller's batch, including rollback.
// One key is copied at a time; an engine transaction-limit error aborts the
// entire deletion rather than leaving effects from independent transactions.
func deleteTableInTransaction(ctx context.Context, tx *badger.Txn, bucket []byte) error {
	prefix, err := badgerEncode(bucket)
	if err != nil {
		return err
	}
	options := badger.DefaultIteratorOptions
	options.PrefetchValues = false
	iterator := tx.NewIterator(options)
	defer iterator.Close()
	for iterator.Seek(prefix); iterator.ValidForPrefix(prefix); iterator.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := tx.Delete(iterator.Item().KeyCopy(nil)); err != nil {
			return err
		}
	}
	return ctx.Err()
}
