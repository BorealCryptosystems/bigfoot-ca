// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"encoding/json"

	"github.com/smallstep/nosql/database"
)

// AddMTCSQLMirrorReplacement binds an authenticated same-head signer change to
// the caller's existing offline role transaction. The caller verifies both
// notes, CA signature and new mirror identity before invoking this method.
// All writers must be stopped. No receipt, candidate or effect ID is changed.
// The new digest identifies the authorized current signature, while the six
// completed receipts continue to identify the original checkpoint effects.
func (db *DB) AddMTCSQLMirrorReplacement(tx *database.Tx, bucket, role []byte,
	expected MTCSQLConfirmedCheckpoint, digest [32]byte,
) error {
	if db == nil || tx == nil || !expected.valid() || digest == [32]byte{} || digest == expected.MirrorSignatureDigest {
		return ErrMTCSQLCheckpointConflict
	}
	key, err := checkpointKeyForRole(role, expected.Origin)
	if err != nil {
		return err
	}
	prior, wire, found, err := readMTCSQLCheckpointAt(db, bucket, key)
	if err != nil || !found || prior != expected {
		return ErrMTCSQLCheckpointConflict
	}
	next := prior
	next.MirrorSignatureDigest = digest
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	tx.Cmp(bucket, mtcSQLAuthorityRoleKey, role)
	tx.Cmp(bucket, []byte(MTCSQLActiveEffectKey), nil)
	tx.Cmp(bucket, key, wire)
	tx.Set(bucket, key, encoded)
	return nil
}
