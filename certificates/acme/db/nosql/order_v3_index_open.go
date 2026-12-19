// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
)

// NewForOfflineV3IndexAudit constructs an offline adapter without creating
// tables. The caller first verifies the durable authority role, v3 marker and
// SQL schema inventory; local callers own the native store lock. Repair is
// permitted only after the operator's writer exclusion has been checked.
func NewForOfflineV3IndexAudit(ctx context.Context,
	store *authoritydb.DB, maintenancePrincipal string,
	writerPrincipals []string,
) (*DB, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil {
		return nil, errors.New("offline v3 index store is unavailable")
	}
	if store.ACMETransactionalSQL() {
		if maintenancePrincipal == "" || len(writerPrincipals) == 0 {
			return nil, errors.New("SQL v3 index audit needs excluded CA writers")
		}
		if err := store.VerifySQLLegacyWriterExclusion(ctx,
			maintenancePrincipal, writerPrincipals); err != nil {
			return nil, err
		}
	} else {
		if maintenancePrincipal != "" || len(writerPrincipals) != 0 {
			return nil, errors.New("local v3 index audit cannot use SQL identities")
		}
		switch store.DB.(type) {
		case *bolt.DB, *badgerV1.DB, *badgerV2.DB:
		default:
			return nil, errors.New("offline v3 index audit needs a persistent store")
		}
	}
	opened := newWithExistingTables(store)
	opened.offlineOrderMaintenance = true
	return opened, nil
}
