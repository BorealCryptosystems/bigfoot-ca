// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

var authorityRoleTable = []byte("bigfoot_authority_role_v1")
var authorityRoleKey = []byte("authority")

type authorityRoleRecord struct {
	Version       int    `json:"version"`
	Role          string `json:"role"`
	CAID          []byte `json:"caId,omitempty"`
	LogNumber     uint16 `json:"logNumber,omitempty"`
	Origin        string `json:"origin,omitempty"`
	ProvisionerID string `json:"provisionerId,omitempty"`
	JournalPath   string `json:"journalPath,omitempty"`
	ViewPath      string `json:"viewPath,omitempty"`
}

func configuredAuthorityRole(cfg *config.Config,
	options *options,
) (authorityRoleRecord, error) {
	record := authorityRoleRecord{Version: 1, Role: "classic"}
	if cfg.MTC == nil && options.mtc == nil {
		return record, nil
	}
	record.Role = "mtc"
	if cfg.MTC != nil {
		record.CAID = append([]byte(nil), cfg.MTC.CAID...)
		record.LogNumber = cfg.MTC.LogNumber
		record.ProvisionerID = cfg.MTC.ProvisionerID
		record.JournalPath = cfg.MTC.JournalPath
		record.ViewPath = cfg.MTC.ViewPath
	} else {
		record.CAID = append([]byte(nil), options.mtc.Runtime.Trust.CAID...)
		record.LogNumber = options.mtc.Runtime.Trust.LogNumber
		record.ProvisionerID = options.mtc.ProvisionerID
		record.JournalPath = options.mtc.Runtime.JournalPath
		record.ViewPath = options.mtc.Runtime.ViewPath
	}
	var err error
	record.Origin, err = certificate.LogOrigin(record.CAID,
		record.LogNumber)
	if err != nil {
		return authorityRoleRecord{}, fmt.Errorf("MTC authority identity: %w", err)
	}
	return record, nil
}

func isSQLAuthorityStore(cfg *db.Config) bool {
	return cfg != nil && (strings.EqualFold(cfg.Type, nosql.MySQLDriver) ||
		strings.EqualFold(cfg.Type, nosql.PostgreSQLDriver))
}

func ensureAuthorityRole(store *db.DB, cfg *config.Config,
	options *options,
) error {
	if store == nil || store.DB == nil || cfg == nil || options == nil {
		return errors.New("authority role store is unavailable")
	}
	want, err := configuredAuthorityRole(cfg, options)
	if err != nil {
		return err
	}
	if err := store.CreateTable(authorityRoleTable); err != nil {
		return fmt.Errorf("authority role table is unavailable: %w", err)
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		return err
	}
	previous, err := store.Get(authorityRoleTable, authorityRoleKey)
	if err == nil {
		if !bytes.Equal(previous, encoded) {
			return errors.New("configured authority role or MTC identity differs from durable role")
		}
		return nil
	}
	if !database.IsErrNotFound(err) {
		return fmt.Errorf("read authority role: %w", err)
	}
	if store.SQLSchemaValidationOnly() || isSQLAuthorityStore(cfg.DB) {
		return errors.New("SQL authority role is absent; initialize the new schema offline")
	}
	if err := ensureEmptyLocalAuthorityTables(store); err != nil {
		return err
	}
	if want.Role == "mtc" {
		if err := ensureNewLocalMTCAuthority(store, cfg, options); err != nil {
			return err
		}
	}
	_, swapped, err := store.CmpAndSwap(authorityRoleTable,
		authorityRoleKey, nil, encoded)
	if err != nil {
		return fmt.Errorf("store authority role: %w", err)
	}
	if !swapped {
		return errors.New("authority role changed during initialization")
	}
	return nil
}

func ensureNewLocalMTCAuthority(store *db.DB, cfg *config.Config,
	options *options,
) error {
	journalPath := ""
	viewPath := ""
	if cfg.MTC != nil {
		journalPath = cfg.MTC.JournalPath
		viewPath = cfg.MTC.ViewPath
	} else {
		journalPath = options.mtc.Runtime.JournalPath
		viewPath = options.mtc.Runtime.ViewPath
	}
	for _, path := range []string{journalPath, viewPath} {
		if path == "" {
			return errors.New("MTC journal or view path is absent")
		}
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("MTC store %s exists without a durable authority role", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect MTC store %s: %w", path, err)
		}
	}
	return nil
}

func ensureEmptyLocalAuthorityTables(store *db.DB) error {
	inspector, ok := store.DB.(interface {
		HasAny([]byte) (bool, error)
	})
	if !ok {
		return errors.New("local store cannot inspect authority contents")
	}
	tables := append(db.AuthorityTableNames(), acmeNoSQL.TableNames()...)
	tables = append(tables, adminNoSQL.TableNames()...)
	tables = append(tables, authorityRoleTable)
	for _, table := range tables {
		found, err := inspector.HasAny(table)
		if err != nil && !database.IsErrNotFound(err) {
			return fmt.Errorf("inspect authority table %s: %w", table, err)
		}
		if found {
			return fmt.Errorf("unmarked authority store contains data in table %s", table)
		}
	}
	return nil
}
