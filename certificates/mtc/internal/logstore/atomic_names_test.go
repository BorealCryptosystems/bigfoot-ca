// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore_test

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCAtomicLocalTableNames(t *testing.T) {
	for _, name := range [][]byte{[]byte("published-intervals"), bytes.Repeat([]byte{'a'}, 255), nil, bytes.Repeat([]byte{'a'}, 256)} {
		owner, _ := openAtomicOwner(t)
		func() {
			defer func() { require.NoError(t, owner.Close()) }()
			layout := logstore.Layout{First: 1, Last: 2, Capacity: 1}
			limits := database.TransactionLimits{MaxKeyBytes: 35, MaxValueBytes: 64}
			err := owner.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				return logstore.InitializeAtomicLayout(tx, layout, [][]byte{name}, nil)
			})
			if len(name) == 0 || len(name) > 255 {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			scope, err := logstore.OpenAtomic(t.Context(), owner, layout, 1, [][]byte{name}, nil)
			require.NoError(t, err)
			require.NoError(t, scope.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				return tx.Set(name, []byte("record"), []byte("value"))
			}))
			require.Error(t, scope.View(t.Context(), limits, func(tx database.ReadTransaction) error {
				_, err := tx.Get([]byte("undeclared-table"), []byte("record"))
				return err
			}))
		}()
	}
}
