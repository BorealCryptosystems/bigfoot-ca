// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"

// SharesAuthorityStore reports whether ACME and the certificate authority
// use the same wrapper and physical transaction store. SLH publication needs
// that identity to compare CA values atomically with the ACME order.
func (db *DB) SharesAuthorityStore(store authoritydb.AuthDB) bool {
	if db == nil || store == nil {
		return false
	}
	owned, ok := db.db.(*authoritydb.DB)
	return ok && owned != nil && owned == store
}
