//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"errors"

	"github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
)

// Badger rejects its optimistic snapshot before sending writes to storage.
// Preserve the provider cause while exposing that guarantee through nosql.
func classifyTransactionConflict(err error) error {
	if errors.Is(err, badger.ErrConflict) {
		return errors.Join(database.ErrTransactionConflict, err)
	}
	return err
}
