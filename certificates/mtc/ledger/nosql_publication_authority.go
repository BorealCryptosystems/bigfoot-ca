// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// AuthorizePublicCheckpoint compares the requested snapshot with the exact
// checkpoint confirmed in the same SQL authority store as the journal.
func (j *NoSQLJournal) AuthorizePublicCheckpoint(effects effect.Claimer,
	state checkpoint.State,
) error {
	if j == nil || j.db == nil || nilNoSQLDependency(effects) ||
		effects.Generation() == 0 || state.Validate() != nil {
		return ErrConflict
	}
	authority, ok := effects.(noSQLLandmarkAuthority)
	if !ok || !authority.SharesJournalStore(j.db) {
		return ErrConflict
	}
	if err := j.db.AuthorityFenceHealth(); err != nil {
		return errors.Join(err, ErrConflict)
	}
	confirmed, found, err := authority.LatestConfirmedCheckpoint()
	if err != nil || !found || confirmed != state {
		return errors.Join(err, ErrConflict)
	}
	published, err := j.Published()
	if err != nil || published != state {
		return errors.Join(err, ErrConflict)
	}
	return nil
}
