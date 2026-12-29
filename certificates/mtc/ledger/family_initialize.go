// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// InitializeLocalNoSQLFamily publishes the first genesis, immutable layout,
// catalog and caller's authority publication in one owner transaction. Tables
// must already exist; the offline caller must own the store exclusively, prove
// its role/ACME tables empty and prepare the independent view before this call.
// sharedTables allow only those caller publication tables. The supplied Tx is
// not modified. No failed or uncertain publication is retried here.
// domain is the UUID already used to bind the prepared independent view.
func InitializeLocalNoSQLFamily(ctx context.Context, store database.DB,
	config NoSQLFamilyConfig, domain uuid.UUID, sharedTables [][]byte, publication *database.Tx,
) (*NoSQLFamily, error) {
	if ctx == nil || nilNoSQLDependency(store) || publication == nil {
		return nil, ErrCorrupt
	}
	identity, err := config.Identity(domain)
	if err != nil {
		return nil, err
	}
	prepared := new(database.Tx)
	for _, op := range publication.Operations {
		if op == nil {
			return nil, database.ErrInvalidTransaction
		}
		entry := *op
		prepared.Operations = append(prepared.Operations, &entry)
	}
	if err := database.PrepareContextUpdateWithTime(ctx, prepared); err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(sharedTables))
	for _, table := range sharedTables {
		allowed[string(table)] = true
	}
	for _, op := range prepared.Operations {
		if !allowed[string(op.Bucket)] {
			return nil, ErrCorrupt
		}
	}
	shared := [][]byte{logstore.LayoutTable(), bytes.Clone(noSQLFamilyTable), bytes.Clone(noSQLFamilyLogs), bytes.Clone(noSQLFamilyLandmarks), bytes.Clone(noSQLFamilyRequests)}
	shared = append(shared, sharedTables...)
	scope, err := logstore.New(store, 1, [][]byte{noSQLJournalTable, noSQLACMEOrderTable}, shared)
	if err != nil {
		return nil, err
	}
	inspector, ok := store.(interface{ HasAny([]byte) (bool, error) })
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	for _, table := range [][]byte{noSQLFamilyTable, noSQLFamilyLogs, noSQLFamilyLandmarks, noSQLFamilyRequests} {
		occupied, err := inspector.HasAny(table)
		if err != nil || occupied {
			return nil, errors.Join(ErrCorrupt, err)
		}
	}
	tx := new(database.Tx)
	if err := logstore.AddLayoutInitialization(ctx, tx, store, config.layout(),
		[][]byte{noSQLJournalTable, noSQLACMEOrderTable}); err != nil {
		return nil, err
	}
	origin, err := certificate.LogOrigin(config.CAID, 1)
	if err != nil {
		return nil, err
	}
	if _, err := AddInitialNoSQLFamilyJournalState(tx, origin, domain); err != nil {
		return nil, err
	}
	tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, nil)
	tx.Set(noSQLFamilyTable, noSQLFamilyKey, config.encode(familyCatalog{identity: identity, current: 1}))
	tx.Operations = append(tx.Operations, prepared.Operations...)
	if err := scope.UpdateContext(ctx, tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
			return nil, err
		}
		return nil, errors.Join(ErrUncertain, err)
	}
	return OpenLocalNoSQLFamily(ctx, store, config)
}
