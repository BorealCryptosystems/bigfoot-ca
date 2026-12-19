// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// deactivatePoPAccount makes the account status authoritative before inspecting
// any PoP index. The caller holds accountMu; the signing claim takes the same
// lock locally and compares this account row in its SQL transaction. Existing
// slots are reclaimed by the bounded PoP sweep and startup reconciliation.
func (db *DB) deactivatePoPAccount(old, next *dbAccount) error {
	if db == nil || old == nil || next == nil ||
		old.ID != next.ID || old.Status != acme.StatusValid ||
		next.Status != acme.StatusDeactivated {
		return errors.New("invalid ACME PoP account deactivation")
	}
	previous, err := json.Marshal(old)
	if err != nil || len(previous) > maxClassicSQLAccountRecordBytes {
		return acme.NewErrorISE("stored account exceeds size limit")
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > maxClassicSQLAccountRecordBytes {
		return acme.NewErrorISE("account exceeds stored size limit")
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(old.ID), previous)
	tx.Set(accountTable, []byte(old.ID), encoded)
	db.popMu.Lock()
	defer db.popMu.Unlock()
	return db.updatePoPAtomicNoGeneration(tx)
}
