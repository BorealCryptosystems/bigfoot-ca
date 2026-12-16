// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	badgerV1 "github.com/dgraph-io/badger"
	badgerV2 "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// The application deactivation test covers a batch twice the admitted
// per-account limit. This test reaches each actual Badger driver's transaction
// limit and verifies that its Update does not publish a partial batch.
func TestPoPBadgerRealTransactionLimitIsAtomic(t *testing.T) {
	for _, driver := range []string{"badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			records := 50000
			if driver == "badgerv1" {
				// V1 stores 512-byte values in its value log, so its
				// transaction estimate counts a short pointer instead.
				records = 200000
			}
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "transaction-limit.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			table := []byte("pop_transaction_limit_probe")
			value := bytes.Repeat([]byte{'v'}, 512)
			tx := new(database.Tx)
			for index := 0; index < records; index++ {
				tx.Set(table, []byte(fmt.Sprintf("k%08d", index)), value)
			}
			err = store.Update(tx)
			if driver == "badgerv1" && !errors.Is(err, badgerV1.ErrTxnTooBig) ||
				driver == "badgerv2" && !errors.Is(err, badgerV2.ErrTxnTooBig) {
				t.Fatalf("driver did not report its real ErrTxnTooBig: %v", err)
			}
			for _, index := range []int{0, records - 1} {
				_, err := store.Get(table, []byte(fmt.Sprintf("k%08d", index)))
				if !nosql.IsErrNotFound(err) {
					t.Fatalf("failed transaction persisted record %d: %v", index, err)
				}
			}
		})
	}
}
