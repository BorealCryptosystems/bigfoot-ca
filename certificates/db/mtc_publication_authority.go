// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/smallstep/nosql/database"
)

// TransactionScope preserves the ownership contract of the selected NoSQL
// handle. The authority wrapper does not confer persistence on an ephemeral DB.
func (db *DB) TransactionScope() database.TransactionScope {
	if db == nil {
		return database.UnavailableTransactions
	}
	return database.ScopeOf(db.DB)
}

// PublicationChecks binds the exact confirmed checkpoint and owner generation
// to the subsequent NoSQL compare-and-publish. A newer confirmation, even if
// its journal publication has not completed, cancels this selection.
func (c *mtcSQLEffectClaimer) PublicationChecks(state checkpoint.State) (*database.Tx, error) {
	if c == nil || c.store == nil || c.origin != state.Origin || c.generation == 0 || state.Validate() != nil {
		return nil, ErrMTCSQLCheckpointConflict
	}
	fence := c.store.authorityFence.Load()
	var owner struct {
		Generation uint64 `json:"generation"`
	}
	if fence == nil || json.Unmarshal(fence.expected, &owner) != nil || owner.Generation != c.generation {
		return nil, ErrMTCSQLCheckpointConflict
	}
	key, err := c.store.mtcCheckpointKey(c.bucket, state.Origin)
	if err != nil {
		return nil, err
	}
	record, wire, found, err := readMTCSQLCheckpointAt(c.store, c.bucket, key)
	if err != nil {
		return nil, err
	}
	if !found || record.Origin != state.Origin || record.Root != state.Root || record.Size != state.Size {
		return nil, ErrMTCSQLCheckpointConflict
	}
	checks := new(database.Tx)
	checks.Cmp(fence.bucket, fence.key, fence.expected)
	checks.Cmp(c.bucket, key, wire)
	return checks, nil
}
