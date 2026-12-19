// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/sha256"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

// CompareCompletedMTCSQLEffectTx adds a comparison of the exact durable
// certificate persistence result to a caller's ACME state transaction. The
// caller must update through this same fenced authority store. This read does
// not grant an effect, restore an account or alter the certificate lifecycle.
func (db *DB) CompareCompletedMTCSQLEffectTx(tx *database.Tx,
	claim effect.Claim, resultHash [32]byte,
) error {
	if db == nil || db.DB == nil || tx == nil ||
		!db.SQLSchemaValidationOnly() || !claim.Valid() ||
		claim.Kind != ledger.SaveCompletedEffectKind ||
		resultHash == [32]byte{} {
		return effect.ErrInvalid
	}
	fence := db.authorityFence.Load()
	if fence == nil || len(fence.bucket) == 0 {
		return ErrMTCSQLEffectConflict
	}
	key := mtcSQLEffectKey(claim.ID)
	wire, err := readMTCSQLEffectRow(db, fence.bucket, key)
	if err != nil {
		return err
	}
	record, err := parseMTCSQLEffect(wire)
	if err != nil || record.Phase != "complete" ||
		record.Claim != claim ||
		sha256.Sum256(record.Result) != resultHash {
		return ErrMTCSQLEffectConflict
	}
	tx.Cmp(fence.bucket, key, wire)
	return nil
}
