// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

type sqlSchemaInspector interface {
	HasAnyTable() (bool, error)
	TableExists([]byte) (bool, error)
}

// InitializeSQLAuthority prepares a new SQL schema and durable role while the CA
// processes are stopped. The caller must supply a database role permitted to
// perform DDL. An unmarked occupied schema is rejected for either role.
func InitializeSQLAuthority(cfg *config.Config) (err error) {
	if cfg == nil || !isSQLAuthorityStore(cfg.DB) {
		return errors.New("SQL initialization requires a SQL CA configuration")
	}
	if err := validateMTCRoleConfig(cfg, &options{}); err != nil {
		return err
	}
	want, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		return err
	}
	store, err := db.OpenSQLForInitialization(cfg.DB)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	inspector, ok := store.DB.(sqlSchemaInspector)
	if !ok {
		return errors.New("SQL driver cannot inspect schema without mutations")
	}
	anyTable, err := inspector.HasAnyTable()
	if err != nil {
		return err
	}
	roleTableExists, err := inspector.TableExists(authorityRoleTable)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		return err
	}
	if roleTableExists {
		current, readErr := store.Get(authorityRoleTable,
			authorityRoleKey)
		if readErr == nil {
			if !bytes.Equal(current, encoded) {
				return errors.New("SQL authority role differs from configuration")
			}
		} else if !database.IsErrNotFound(readErr) {
			return fmt.Errorf("read SQL authority role: %w", readErr)
		}
		if database.IsErrNotFound(readErr) {
			return errors.New("SQL role table exists without identity; refuse unmarked schema")
		}
	} else if anyTable {
		return errors.New("SQL authority requires a new, unmarked schema")
	}
	if err := store.CreateTable(authorityRoleTable); err != nil {
		return fmt.Errorf("create SQL authority role table: %w", err)
	}
	current, readErr := store.Get(authorityRoleTable,
		authorityRoleKey)
	if database.IsErrNotFound(readErr) {
		_, swapped, writeErr := store.CmpAndSwap(authorityRoleTable,
			authorityRoleKey, nil, encoded)
		if writeErr != nil {
			return fmt.Errorf("write SQL authority role: %w", writeErr)
		}
		if !swapped {
			return errors.New("SQL authority role changed during initialization")
		}
	} else if readErr != nil || !bytes.Equal(current, encoded) {
		return errors.New("SQL authority role changed during initialization")
	}
	for _, table := range append(db.AuthorityTableNames(),
		append(acmeNoSQL.TableNames(), adminNoSQL.TableNames()...)...) {
		if err := store.CreateTable(table); err != nil {
			return fmt.Errorf("create SQL table %s: %w", table, err)
		}
	}
	if want.Role == "mtc" {
		initial, err := ledger.SQLContinuityWire(
			ledger.InitialSQLContinuity())
		if err != nil {
			return err
		}
		current, err := store.Get(authorityRoleTable,
			authoritySQLContinuityKey)
		if database.IsErrNotFound(err) {
			_, swapped, writeErr := store.CmpAndSwap(
				authorityRoleTable, authoritySQLContinuityKey,
				nil, initial)
			if writeErr != nil || !swapped {
				return errors.New("SQL MTC continuity initialization conflicted")
			}
		} else if err != nil || !bytes.Equal(current, initial) {
			return errors.New("SQL MTC continuity is not an empty new authority")
		}
	}
	if strings.EqualFold(cfg.DB.Type, "postgresql") {
		proof, err := store.EnablePostgreSQLSLHProofCertificateIndex(
			cfg.DB.DataSource, cfg.DB.Database)
		if err != nil {
			return err
		}
		closer, ok := proof.(interface{ Close() error })
		if !ok {
			return errors.New("PostgreSQL proof migration did not provide a closable store")
		}
		if err := closer.Close(); err != nil {
			return err
		}
	}
	return nil
}
