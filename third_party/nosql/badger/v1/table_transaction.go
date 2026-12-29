//go:build !nobadger && !nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"

	"github.com/dgraph-io/badger"
)

// A table command in a batch must use that batch's transaction. Opening an
// independent transaction would leave schema effects behind after rollback.
// Only one copied key is retained; Badger's transaction limit fails atomically
// for a deletion too large for one transaction, rather than partially deleting.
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
