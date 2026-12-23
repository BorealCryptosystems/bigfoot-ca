// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"

	"github.com/smallstep/nosql/database"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// EnableExclusiveSQLAdmin permanently upgrades an existing stopped SQL
// authority. The initializer verifies the exact offline target and principal
// exclusion. No DDL, schema repair or automatic retry is performed.
func EnableExclusiveSQLAdmin(ctx context.Context, cfg *config.Config, initDB *db.Config,
	initializer, runtime string, expectedTarget [sha256.Size]byte,
) (err error) {
	if ctx == nil || ctx.Err() != nil || cfg == nil || cfg.AuthorityConfig == nil ||
		!cfg.AuthorityConfig.ExclusiveSQLAdmin || cfg.ValidateExclusiveSQLAdmin() != nil ||
		!isSQLAuthorityStore(initDB) || !strings.EqualFold(cfg.DB.Type, initDB.Type) ||
		cfg.DB.Database == "" || cfg.DB.Database != initDB.Database ||
		initDB.DataSource == "" || cfg.DB.DataSource == "" || expectedTarget == [sha256.Size]byte{} ||
		initializer == "" || runtime == "" || initializer == runtime {
		return errors.New("invalid offline SQL administration configuration")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || !role.ExclusiveSQLAdmin || role.Role != string(classicAuthorityRole) {
		return errors.New("exclusive SQL administration requires a classical role")
	}
	role.Version = 3
	next, err := json.Marshal(role)
	if err != nil {
		return err
	}
	role.ExclusiveSQLAdmin = false
	previous, err := json.Marshal(role)
	if err != nil {
		return err
	}
	store, err := db.OpenForRole(initDB)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()

	// Validate the existing schema without DDL before pinning a session.
	// A one-connection initializer must not wait on its own pinned handle.
	base := *cfg
	auth := *cfg.AuthorityConfig
	auth.ExclusiveSQLAdmin = false
	base.AuthorityConfig = &auth
	if !store.SQLSchemaValidationOnly() || ensureAuthorityRole(store, &base, &options{}) != nil {
		return errors.New("existing SQL authority is absent, incompatible or already exclusive")
	}
	session, err := store.OpenEmptyAuthorityInit(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, session.Close()) }()
	target, err := session.TargetIdentity(ctx)
	if err != nil || len(target) == 0 || len(target) > 4096 || sha256.Sum256(target) != expectedTarget {
		return errors.New("offline SQL authority target does not match")
	}
	if err := checkEmptySQLSession(ctx, session, target, initializer, runtime); err != nil {
		return err
	}
	barrier, err := acmedb.IdleClassicSQLBarrier(ctx, session)
	if err != nil {
		return err
	}
	owner, ok := session.(interface {
		EnableExclusiveSQLAdmin(context.Context, database.SQLAdminTransition) error
	})
	if !ok {
		return errors.New("SQL driver does not support exclusive administration migration")
	}
	transition := database.SQLAdminTransition{
		CurrentRole: previous,
		NextRole:    next,
		Barrier:     barrier,
	}
	if err := owner.EnableExclusiveSQLAdmin(ctx, transition); err != nil {
		return errors.New("offline SQL administration update refused or uncertain, inspect durable state")
	}
	observed, err := session.GetBounded(ctx, authorityRoleTable, authorityRoleKey, 4096)
	if err != nil || !bytes.Equal(observed, next) {
		return errors.New("cannot confirm the exclusive SQL administration role")
	}
	return nil
}
