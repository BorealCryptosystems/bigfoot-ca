// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func configuredMTCSQLView(cfg *config.Config) (*db.Config, error) {
	if cfg == nil || cfg.DB == nil || cfg.MTC == nil ||
		!isSQLAuthorityStore(cfg.DB) ||
		cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB) != nil ||
		cfg.MTC.ViewStore == nil {
		return nil, errors.New("MTC SQL view configuration is invalid")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return nil, errors.New("MTC SQL view authority role is invalid")
	}
	return cfg.MTC.ViewStore, nil
}

func validateMTCSQLViewInitTarget(runtimeDB, initDB *db.Config) error {
	if !isSQLAuthorityStore(runtimeDB) ||
		!isSQLAuthorityStore(initDB) ||
		!strings.EqualFold(runtimeDB.Type, initDB.Type) ||
		runtimeDB.DataSource == "" || initDB.DataSource == "" ||
		runtimeDB.Database == "" ||
		runtimeDB.Database != initDB.Database {
		return errors.New("MTC SQL view initialization target is invalid")
	}
	return nil
}

// MTCSQLViewTargetDigest inspects the configured independent target without
// creating a schema. The caller compares this digest with all other CA-owned
// restoration domains before asking the initializer to write.
func MTCSQLViewTargetDigest(ctx context.Context, cfg *config.Config,
	initDB *db.Config,
) ([sha256.Size]byte, error) {
	runtimeDB, err := configuredMTCSQLView(cfg)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := validateMTCSQLViewInitTarget(runtimeDB, initDB); err != nil {
		return [sha256.Size]byte{}, err
	}
	return SQLAuthorityTargetDigest(ctx, initDB)
}

// InitializeEmptyMTCSQLView creates the signing view in one pre-provisioned
// empty SQL database. The runtime principal is excluded before DDL; the
// supplied target identities must include the authority and each configured
// lifecycle trust domain so the view cannot share their restoration target.
func InitializeEmptyMTCSQLView(ctx context.Context, cfg *config.Config,
	initDB *db.Config, initPrincipal, servicePrincipal string,
	expectedTarget [sha256.Size]byte,
	excludedTargets [][sha256.Size]byte,
) (err error) {
	runtimeDB, err := configuredMTCSQLView(cfg)
	if err != nil {
		return err
	}
	minimumExclusions := 1
	if cfg.MTC.Lifecycle != nil {
		minimumExclusions = 3
	}
	if ctx == nil || ctx.Err() != nil ||
		initPrincipal == "" || servicePrincipal == "" ||
		initPrincipal == servicePrincipal ||
		expectedTarget == ([sha256.Size]byte{}) ||
		len(excludedTargets) < minimumExclusions {
		return errors.New("MTC SQL view initialization configuration is invalid")
	}
	for index, excluded := range excludedTargets {
		if excluded == ([sha256.Size]byte{}) || excluded == expectedTarget {
			return errors.New("MTC SQL view target is not independent")
		}
		for _, earlier := range excludedTargets[:index] {
			if excluded == earlier {
				return errors.New("MTC SQL view exclusions are not distinct")
			}
		}
	}
	if err := validateMTCSQLViewInitTarget(runtimeDB, initDB); err != nil {
		return err
	}
	origin, err := certificate.LogOrigin(cfg.MTC.CAID,
		cfg.MTC.LogNumber)
	if err != nil {
		return err
	}
	domainID, err := newMTCSQLDomainID()
	if err != nil {
		return err
	}
	var familyConfig *cosign.FamilyViewConfig
	if cfg.MTC.LastLogNumber != 0 {
		domain, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		copy(domainID[:16], domain[:])
		family, err := configuredMTCFamily(cfg.MTC)
		if err != nil {
			return err
		}
		identity, err := family.Identity(domain)
		if err != nil {
			return err
		}
		view, err := configuredMTCFamilyView(cfg.MTC, identity)
		if err != nil {
			return err
		}
		familyConfig = &view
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
		return errors.New("MTC SQL view target differs from inspected target")
	}
	if err := session.VerifyRuntimeExclusion(ctx,
		initPrincipal, servicePrincipal); err != nil {
		return fmt.Errorf("MTC SQL view runtime principal is not excluded: %w", err)
	}
	occupied, err := session.HasAnyTable(ctx)
	if err != nil || occupied {
		return errors.New("MTC SQL view target is occupied or unavailable")
	}
	table := cosign.NoSQLViewTable()
	role := []byte("mtc-ca-view-v1")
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
	tables := [][]byte{table, mtcSQLDomainIDTable}
	if familyConfig != nil {
		tables = append(cosign.NoSQLFamilyViewTables(), mtcSQLDomainIDTable)
	}
	for _, table := range tables {
		if err := session.CreateTable(ctx, table); err != nil {
			return fmt.Errorf("create MTC signing view table: %w", err)
		}
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	if err := session.EnsureValueCapacity(ctx, table,
		database.MaxBoundedGetValueBytes); err != nil {
		return fmt.Errorf("MTC SQL signing view capacity: %w", err)
	}
	if err := session.VerifyExpectedTables(ctx,
		tables,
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
	if familyConfig != nil {
		_, err = cosign.InitializeFamilyViewsPublication(ctx, &mtcFamilyInitSession{DB: store, session: session, ctx: ctx, tables: tables, marker: marker[:]},
			*familyConfig, [][]byte{emptySQLInitTable, mtcSQLDomainIDTable}, publication)
	} else {
		err = cosign.AddInitialNoSQLViewState(publication, origin)
		if err == nil {
			err = session.Update(ctx, publication)
		}
	}
	if err != nil {
		return fmt.Errorf("MTC view publication failed; inspect durable state offline: %w", err)
	}
	if _, err := session.GetBounded(ctx, emptySQLInitTable,
		emptySQLInitKey, sha256.Size); !database.IsErrNotFound(err) {
		return errors.New("MTC SQL view pending marker remains or is unavailable")
	}
	storedDomainID, err := session.GetBounded(ctx, mtcSQLDomainIDTable,
		mtcSQLDomainIDKey, sha256.Size)
	if err != nil || !bytes.Equal(storedDomainID, domainID[:]) {
		return errors.New("MTC SQL view domain ID was not published")
	}
	if familyConfig != nil {
		views, err := cosign.OpenFencedFamilyViews(ctx, store, *familyConfig)
		if err != nil {
			return err
		}
		if err := views.Empty(ctx, 1); err != nil {
			return err
		}
	} else {
		storedOrigin, err := session.GetBounded(ctx, table,
			[]byte("origin"), 255)
		if err != nil || !bytes.Equal(storedOrigin, []byte(origin)) {
			return errors.New("MTC SQL view origin was not published")
		}
		current, err := session.GetBounded(ctx, table,
			[]byte("current"), 40)
		if err != nil || !binaryEmptyViewHead(current) {
			return errors.New("MTC SQL view genesis head was not published")
		}
	}

	identity, err := session.TargetIdentity(ctx)
	if err != nil || !bytes.Equal(identity, target) {
		return errors.New("MTC SQL view target changed after publication")
	}
	return nil
}

func binaryEmptyViewHead(wire []byte) bool {
	if len(wire) != 40 || binary.BigEndian.Uint64(wire[:8]) != 0 {
		return false
	}
	root := merkle.EmptyHash()
	return bytes.Equal(wire[8:], root[:])
}
