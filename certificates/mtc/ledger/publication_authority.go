// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// AuthorizePublicCheckpoint refuses SQL publication from a local bbolt log.
// SQL publication requires NoSQLJournal and the same authority SQL store.
func (j *Journal) AuthorizePublicCheckpoint(effect.Claimer,
	checkpoint.State,
) error {
	return ErrConflict
}
