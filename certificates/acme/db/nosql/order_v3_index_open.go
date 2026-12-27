// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"fmt"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

// NewForOfflineV3IndexAudit constructs an offline adapter without creating
// tables. The caller first verifies the durable authority role, v3 marker and
// SQL schema inventory; local callers own the native store lock. Repair is
// permitted only after the operator's writer exclusion has been checked.
func NewForOfflineV3IndexAudit(ctx context.Context,
	store *authoritydb.DB, maintenancePrincipal string,
	writerPrincipals []string,
) (*DB, error) {
	if ctx == nil || store == nil || store.DB == nil {
		return nil, errors.New("offline v3 index store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("offline v3 index audit canceled: %w", err)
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
		if database.ScopeOf(store.DB) != database.ExclusiveFileTransactions {
			return nil, errors.New("offline v3 index audit needs a persistent store")
		}
	}
	opened := newWithExistingTables(store)
	opened.offlineOrderMaintenance = true
	return opened, nil
}
