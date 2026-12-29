// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// MTCLifecycleSQLStore selects one independent trust domain to prepare.
type MTCLifecycleSQLStore string

const (
	MTCLifecycleSQLState  MTCLifecycleSQLStore = "lifecycle-state"
	MTCLifecycleSQLAnchor MTCLifecycleSQLStore = "lifecycle-anchor"
)

func configuredMTCLifecycleStore(cfg *config.Config,
	selected MTCLifecycleSQLStore,
) (*db.Config, error) {
	if cfg == nil || cfg.DB == nil || cfg.MTC == nil ||
		cfg.MTC.Lifecycle == nil || !isSQLAuthorityStore(cfg.DB) ||
		cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB) != nil {
		return nil, errors.New("MTC lifecycle SQL configuration is invalid")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return nil, errors.New("MTC lifecycle SQL authority role is invalid")
	}
	switch selected {
	case MTCLifecycleSQLState:
		return cfg.MTC.Lifecycle.StateStore, nil
	case MTCLifecycleSQLAnchor:
		return cfg.MTC.Lifecycle.AnchorStore, nil
	default:
		return nil, errors.New("MTC lifecycle SQL store selection is invalid")
	}
}

// MTCLifecycleSQLTargetDigest inspects the independently configured SQL
// target for one lifecycle trust domain without creating a schema.
func MTCLifecycleSQLTargetDigest(ctx context.Context, cfg *config.Config,
	selected MTCLifecycleSQLStore, initDB *db.Config,
) ([sha256.Size]byte, error) {
	runtimeDB, err := configuredMTCLifecycleStore(cfg, selected)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := validateMTCLifecycleInitTarget(runtimeDB, initDB); err != nil {
		return [sha256.Size]byte{}, err
	}
	return SQLAuthorityTargetDigest(ctx, initDB)
}

func validateMTCLifecycleInitTarget(runtimeDB, initDB *db.Config) error {
	if !isSQLAuthorityStore(runtimeDB) ||
		!isSQLAuthorityStore(initDB) ||
		!strings.EqualFold(runtimeDB.Type, initDB.Type) ||
		runtimeDB.DataSource == "" || initDB.DataSource == "" ||
		runtimeDB.Database == "" ||
		runtimeDB.Database != initDB.Database {
		return errors.New("MTC lifecycle SQL initialization target is invalid")
	}
	return nil
}

// InitializeEmptyMTCLifecycleSQLStore creates only the trust table in one
// pre-provisioned empty SQL database. The initialization principal must be
// distinct from and exclude the runtime principal before the first DDL.
// PostgreSQL rolls back an interrupted transaction; an interrupted MySQL
// phase retains its pending marker for explicit offline repair.
func InitializeEmptyMTCLifecycleSQLStore(ctx context.Context,
	cfg *config.Config, selected MTCLifecycleSQLStore, initDB *db.Config,
	initPrincipal, servicePrincipal string,
	expectedTarget [sha256.Size]byte,
) (err error) {
	runtimeDB, err := configuredMTCLifecycleStore(cfg, selected)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil ||
		initPrincipal == "" || servicePrincipal == "" ||
		initPrincipal == servicePrincipal ||
		expectedTarget == ([sha256.Size]byte{}) {
		return errors.New("MTC lifecycle SQL initialization configuration is invalid")
	}
	if err := validateMTCLifecycleInitTarget(runtimeDB, initDB); err != nil {
		return err
	}
	table, valueBytes, err := mtcLifecycleSchemaRequirement(cfg.MTC.Lifecycle)
	if err != nil {
		return err
	}
	domainID, err := newMTCSQLDomainID()
	if err != nil {
		return err
	}
	store, err := db.OpenForRole(initDB)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	session, err := store.OpenEmptyAuthorityInit(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, session.Close()) }()
	target, err := session.TargetIdentity(ctx)
	if err != nil || len(target) == 0 || len(target) > 4096 ||
		sha256.Sum256(target) != expectedTarget {
		return errors.New("MTC lifecycle SQL target differs from inspected target")
	}
	if err := session.VerifyRuntimeExclusion(ctx, initPrincipal,
		servicePrincipal); err != nil {
		return fmt.Errorf("MTC lifecycle SQL runtime principal is not excluded: %w", err)
	}
	occupied, err := session.HasAnyTable(ctx)
	if err != nil || occupied {
		return errors.New("MTC lifecycle SQL target is occupied or unavailable")
	}
	role := []byte("mtc-trust-" + string(selected) + "-v1")
	marker := emptySQLInitMarker(target, role,
		initPrincipal, servicePrincipal)
	if err := session.BeginEmptySchema(ctx, emptySQLInitTable,
		emptySQLInitKey, marker[:]); err != nil {
		return err
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	if err := session.CreateTable(ctx, table); err != nil {
		return fmt.Errorf("create MTC lifecycle trust table: %w", err)
	}
	if err := session.CreateTable(ctx, mtcSQLDomainIDTable); err != nil {
		return fmt.Errorf("create MTC lifecycle SQL identity table: %w", err)
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	if err := session.EnsureValueCapacity(ctx, table, valueBytes); err != nil {
		return fmt.Errorf("MTC lifecycle SQL value capacity: %w", err)
	}
	if err := session.VerifyExpectedTables(ctx,
		[][]byte{table, mtcSQLDomainIDTable},
		emptySQLInitTable, emptySQLInitKey, marker[:]); err != nil {
		return err
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	publication := new(database.Tx)
	publication.Cmp(emptySQLInitTable, emptySQLInitKey, marker[:])
	publication.Del(emptySQLInitTable, emptySQLInitKey)
	publication.Cmp(mtcSQLDomainIDTable, mtcSQLDomainIDKey, nil)
	publication.Set(mtcSQLDomainIDTable, mtcSQLDomainIDKey, domainID[:])
	if err := session.Update(ctx, publication); err != nil {
		return errors.New("MTC lifecycle SQL publication is uncertain; inspect durable state offline")
	}
	if _, err := session.GetBounded(ctx, emptySQLInitTable,
		emptySQLInitKey, sha256.Size); !database.IsErrNotFound(err) {
		return errors.New("MTC lifecycle SQL pending marker remains or is unavailable")
	}
	storedDomainID, err := session.GetBounded(ctx, mtcSQLDomainIDTable,
		mtcSQLDomainIDKey, sha256.Size)
	if err != nil || !bytes.Equal(storedDomainID, domainID[:]) {
		return errors.New("MTC lifecycle SQL domain ID was not published")
	}
	if _, err := session.GetBounded(ctx, table, []byte("identity"), 255); !database.IsErrNotFound(err) {
		return errors.New("MTC lifecycle SQL trust table is occupied or unavailable")
	}
	current, err := session.TargetIdentity(ctx)
	if err != nil || !bytes.Equal(current, target) {
		return errors.New("MTC lifecycle SQL target changed after publication")
	}
	return nil
}

// A prepared generation domain supports the bounded security record as well as
// the policy. Runtime opening only checks capacity; it never widens this schema.
func mtcLifecycleSchemaRequirement(lifecycle *config.MTCLifecycleConfig) ([]byte, int, error) {
	if lifecycle == nil || lifecycle.MaxPolicyBytes <= 0 || lifecycle.MaxPolicyBytes > database.MaxBoundedGetValueBytes-40 {
		return nil, 0, errMTCServices
	}
	switch lifecycle.TrustMode {
	case "generation":
		return []byte(truststate.GenerationTableName), database.MaxBoundedGetValueBytes, nil
	case "":
		return truststate.ValueRequirement(lifecycle.MaxPolicyBytes)
	default:
		return nil, 0, errMTCServices
	}
}
