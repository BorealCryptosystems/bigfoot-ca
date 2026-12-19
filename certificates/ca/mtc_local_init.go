// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"fmt"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// initializeEmptyLocalMTCAuthority publishes the authority role, ACME v3
// marker, quota policy and empty MTC journal in one conditional transaction.
// Table creation happens first and is never interpreted as publication.
func initializeEmptyLocalMTCAuthority(store *db.DB,
	limits acmeNoSQL.OrderV3Limits, roleTable, roleKey, role []byte,
	origin string,
) error {
	if store == nil || store.DB == nil || origin == "" {
		return errors.New("local MTC authority store is unavailable")
	}
	journalTables := [][]byte{
		ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable(),
	}
	for _, table := range journalTables {
		if err := store.CreateTable(table); err != nil {
			return fmt.Errorf("create local MTC table %s: %w", table, err)
		}
	}
	inspector, ok := store.DB.(interface {
		HasAny([]byte) (bool, error)
	})
	if !ok {
		return errors.New("local MTC store cannot prove empty tables")
	}
	for _, table := range append(acmeNoSQL.TableNames(), journalTables...) {
		occupied, err := inspector.HasAny(table)
		if err != nil || occupied {
			return fmt.Errorf("local MTC table %s is occupied or unavailable: %w",
				table, errors.Join(err, ledger.ErrCorrupt))
		}
	}
	tx, _, err := acmeNoSQL.BuildEmptyOrdersV3Tx(limits,
		roleTable, roleKey, role)
	if err != nil {
		return err
	}
	if _, err := ledger.AddInitialNoSQLJournalState(tx, origin); err != nil {
		return err
	}
	if err := store.Update(tx); err != nil {
		return errors.New("local MTC authority publication is uncertain; inspect the durable role and journal offline")
	}
	return nil
}
