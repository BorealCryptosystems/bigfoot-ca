// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

var emptySQLInitTable = []byte("bigfoot_authority_init_v1")
var emptySQLInitKey = []byte("pending")

// SQLAuthorityTargetDigest identifies the physical SQL target seen by a pinned
// initializer session. Operators must compare it before permitting DDL.
func SQLAuthorityTargetDigest(ctx context.Context,
	initDB *db.Config,
) (digest [sha256.Size]byte, err error) {
	if ctx == nil || ctx.Err() != nil || !isSQLAuthorityStore(initDB) {
		return digest, errors.New("SQL target inspection configuration is invalid")
	}
	store, err := db.OpenForRole(initDB)
	if err != nil {
		return digest, err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	session, err := store.OpenEmptyAuthorityInit(ctx)
	if err != nil {
		return digest, err
	}
	defer func() { err = errors.Join(err, session.Close()) }()
	target, err := session.TargetIdentity(ctx)
	if err != nil || len(target) == 0 || len(target) > 4096 {
		return digest, errors.New("SQL target identity is unavailable")
	}
	return sha256.Sum256(target), nil
}

// InitializeEmptySQLAuthority creates one authority in a pre-provisioned empty
// PostgreSQL schema or MySQL database. The distinct initialization principal
// must have excluded the runtime principal before the first DDL operation.
// An interrupted MySQL DDL phase remains pending and requires offline repair.
func InitializeEmptySQLAuthority(ctx context.Context, cfg *config.Config,
	initDB *db.Config, initPrincipal, servicePrincipal string,
	expectedTarget [sha256.Size]byte, mtcDomains ...MTCSQLDomainIDs,
) (err error) {
	if cfg != nil && cfg.RAOperations != nil {
		return errors.New("initialize the classic SQL authority before enabling RA operations")
	}
	if ctx == nil || ctx.Err() != nil || cfg == nil || cfg.DB == nil ||
		!isSQLAuthorityStore(cfg.DB) || !isSQLAuthorityStore(initDB) ||
		!strings.EqualFold(cfg.DB.Type, initDB.Type) ||
		cfg.DB.DataSource == "" || initDB.DataSource == "" ||
		cfg.DB.Database == "" || cfg.DB.Database != initDB.Database ||
		initPrincipal == "" || servicePrincipal == "" ||
		initPrincipal == servicePrincipal ||
		expectedTarget == ([sha256.Size]byte{}) {
		return errors.New("empty SQL authority initialization configuration is invalid")
	}
	if err := acmeNoSQL.CheckOrderV3Available(); err != nil {
		return err
	}
	limits, err := configuredOrderV3Limits(cfg.ACMEOrderLimits)
	if err != nil {
		return err
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		return err
	}
	if role.Role == string(mtcAuthorityRole) {
		if len(mtcDomains) != 1 ||
			mtcDomains[0].validate(cfg.MTC.Lifecycle != nil) != nil {
			return errors.New("MTC SQL domain IDs are absent or invalid")
		}
		if role.LastLogNumber != 0 {
			if _, err := mtcFamilyDomain(mtcDomains[0].View); err != nil {
				return err
			}
		}
		role.ViewDomainID = append([]byte(nil), mtcDomains[0].View[:]...)
		if cfg.MTC.Lifecycle != nil {
			role.LifecycleStateDomainID = append([]byte(nil), mtcDomains[0].State[:]...)
			role.LifecycleAnchorDomainID = append([]byte(nil), mtcDomains[0].Anchor[:]...)
		}
	} else if len(mtcDomains) != 0 {
		return errors.New("SQL domain IDs apply only to an MTC authority")
	}
	role.Version = 3
	roleWire, err := json.Marshal(role)
	if err != nil {
		return err
	}
	if len(roleWire) > 4096 {
		return errors.New("SQL authority role exceeds its bounded read limit")
	}
	tx, policy, err := acmeNoSQL.BuildEmptyOrdersV3Tx(limits,
		authorityRoleTable, authorityRoleKey, roleWire)
	if err != nil {
		return err
	}
	if cfg.ACMEPoP != nil {
		if err := acmeNoSQL.AppendInitialPoPMetadata(tx, cfg.ACMEPoP, true); err != nil {
			return err
		}
	}
	tx.Cmp(authorityRoleTable, authorityEABIndexKey, nil)
	tx.Set(authorityRoleTable, authorityEABIndexKey,
		authorityEABIndexComplete)
	if role.Role == string(classicAuthorityRole) {
		if err := appendSharedSignatureProfiles(tx, cfg); err != nil {
			return err
		}
		if err := acmeNoSQL.AppendInitialClassicSQLBarrier(tx); err != nil {
			return err
		}
	}
	var mtcGenesis []byte
	if role.Role == string(mtcAuthorityRole) {
		if cfg.MTC == nil || cfg.MTC.MaxCRLBytes < 0 ||
			cfg.MTC.MaxCRLBytes > db.MaxMTCCRLDERBytes {
			return errors.New("MTC SQL CRL configuration is invalid")
		}
		origin, originErr := certificate.LogOrigin(cfg.MTC.CAID,
			cfg.MTC.LogNumber)
		if originErr != nil {
			return originErr
		}
		if cfg.MTC.LastLogNumber == 0 {
			initial, initialErr := ledger.AddInitialNoSQLJournalState(tx, origin)
			if initialErr != nil {
				return initialErr
			}
			mtcGenesis = initial
		}
		continuity, err := ledger.SQLContinuityWire(
			ledger.InitialSQLContinuity())
		if err != nil {
			return err
		}
		tx.Cmp(authorityRoleTable, authoritySQLContinuityKey, nil)
		tx.Set(authorityRoleTable, authoritySQLContinuityKey,
			continuity)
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
		return errors.New("SQL initialization target differs from inspected target")
	}
	if err := session.VerifyRuntimeExclusion(ctx, initPrincipal,
		servicePrincipal); err != nil {
		return fmt.Errorf("SQL runtime principal is not excluded: %w", err)
	}
	occupied, err := session.HasAnyTable(ctx)
	if err != nil || occupied {
		return errors.New("SQL initialization target is occupied or unavailable")
	}
	marker := emptySQLInitMarker(target, roleWire,
		initPrincipal, servicePrincipal)
	if err := session.BeginEmptySchema(ctx, emptySQLInitTable,
		emptySQLInitKey, marker[:]); err != nil {
		return err
	}
	tables := emptySQLAuthorityTables(role)
	for _, table := range tables {
		if err := checkEmptySQLSession(ctx, session, target,
			initPrincipal, servicePrincipal); err != nil {
			return err
		}
		if err := session.CreateTable(ctx, table); err != nil {
			return fmt.Errorf("create SQL authority table %s: %w", table, err)
		}
	}
	for _, requirement := range emptySQLValueRequirements(role) {
		if err := checkEmptySQLSession(ctx, session, target,
			initPrincipal, servicePrincipal); err != nil {
			return err
		}
		if err := session.EnsureValueCapacity(ctx, requirement.Table,
			requirement.RequiredBytes); err != nil {
			return fmt.Errorf("SQL value capacity for %s: %w",
				requirement.Table, err)
		}
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	if err := session.PrepareSLHProofIndex(ctx); err != nil {
		return err
	}
	if err := session.VerifyExpectedTables(ctx, tables, emptySQLInitTable,
		emptySQLInitKey, marker[:]); err != nil {
		return err
	}
	if err := checkEmptySQLSession(ctx, session, target,
		initPrincipal, servicePrincipal); err != nil {
		return err
	}
	publication := new(database.Tx)
	publication.Cmp(emptySQLInitTable, emptySQLInitKey, marker[:])
	publication.Del(emptySQLInitTable, emptySQLInitKey)
	publication.Operations = append(publication.Operations, tx.Operations...)
	if role.LastLogNumber != 0 {
		family, familyErr := configuredMTCFamily(cfg.MTC)
		if familyErr != nil {
			return familyErr
		}
		var viewID [32]byte
		copy(viewID[:], role.ViewDomainID)
		domain, domainErr := mtcFamilyDomain(viewID)
		if domainErr != nil {
			return domainErr
		}
		shared := append(append(acmeNoSQL.TableNames(), authorityRoleTable), emptySQLInitTable)
		_, err = ledger.InitializeLocalNoSQLFamily(ctx, &mtcFamilyInitSession{DB: store, session: session, ctx: ctx, tables: tables, marker: marker[:]},
			family, domain, shared, publication)
	} else {
		err = session.Update(ctx, publication)
	}
	if err != nil {
		return fmt.Errorf("authority publication failed; inspect durable state offline: %w", err)
	}
	if err := acmeNoSQL.VerifyEmptyOrdersV3Publication(ctx, session,
		authorityRoleTable, authorityRoleKey, roleWire, policy); err != nil {
		return err
	}
	if role.Role == string(classicAuthorityRole) {
		if err := acmeNoSQL.CheckInitialClassicSQLBarrier(ctx, session); err != nil {
			return err
		}
	}
	if cfg.ACMEPoP != nil {
		if err := acmeNoSQL.VerifyInitialSQLPoP(ctx, session, cfg.ACMEPoP); err != nil {
			return err
		}
	}
	eab, err := session.GetBounded(ctx, authorityRoleTable,
		authorityEABIndexKey, len(authorityEABIndexComplete))
	if err != nil || !bytes.Equal(eab, authorityEABIndexComplete) {
		return errors.New("SQL EAB publication differs from durable state")
	}
	if role.Role == string(mtcAuthorityRole) {
		if role.LastLogNumber != 0 {
			family, familyErr := openConfiguredMTCFamily(ctx, store, cfg.MTC)
			if familyErr != nil {
				return familyErr
			}
			identity, number, familyErr := family.Current(ctx)
			var viewID [32]byte
			copy(viewID[:], role.ViewDomainID)
			domain, domainErr := mtcFamilyDomain(viewID)
			if familyErr != nil || domainErr != nil || identity.Domain != domain || number != 1 {
				return errors.New("MTC family genesis differs from published identity")
			}
		} else {
			storedHead, readErr := session.GetBounded(ctx, ledger.NoSQLJournalTable(), ledger.NoSQLJournalStateKey(), len(mtcGenesis))
			if readErr != nil || !bytes.Equal(storedHead, mtcGenesis) {
				return errors.New("SQL MTC journal genesis differs from durable state")
			}
		}
		continuity, wireErr := ledger.SQLContinuityWire(
			ledger.InitialSQLContinuity())
		if wireErr != nil {
			return wireErr
		}
		stored, readErr := session.GetBounded(ctx, authorityRoleTable,
			authoritySQLContinuityKey, maxMTCSQLOwnerRowBytes)
		if readErr != nil || !bytes.Equal(stored, continuity) {
			return errors.New("SQL MTC continuity publication differs from durable state")
		}
	}
	if _, err := session.GetBounded(ctx, emptySQLInitTable,
		emptySQLInitKey, sha256.Size); !database.IsErrNotFound(err) {
		return errors.New("SQL pending initialization marker remains or is unavailable")
	}
	return nil
}

func emptySQLInitMarker(target, role []byte, initPrincipal,
	servicePrincipal string,
) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-empty-init-v1"))
	for _, part := range [][]byte{target, role,
		[]byte(initPrincipal), []byte(servicePrincipal)} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(part)
	}
	var result [sha256.Size]byte
	copy(result[:], h.Sum(nil))
	return result
}

func checkEmptySQLSession(ctx context.Context,
	session database.EmptyAuthorityInit, target []byte,
	initPrincipal, servicePrincipal string,
) error {
	if err := session.Health(ctx); err != nil {
		return err
	}
	current, err := session.TargetIdentity(ctx)
	if err != nil || !bytes.Equal(current, target) {
		return errors.New("SQL initialization target changed")
	}
	return session.VerifyRuntimeExclusion(ctx,
		initPrincipal, servicePrincipal)
}

func emptySQLAuthorityTables(role authorityRoleRecord) [][]byte {
	all := append([][]byte{authorityRoleTable}, db.AuthorityTableNames()...)
	all = append(all, acmeNoSQL.TableNames()...)
	all = append(all, adminNoSQL.TableNames()...)
	if role.Role == string(mtcAuthorityRole) {
		if role.LastLogNumber != 0 {
			all = append(all, ledger.NoSQLFamilyTables()...)
		} else {
			all = append(all, ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable())
		}
	}
	seen := make(map[string]struct{}, len(all))
	result := make([][]byte, 0, len(all))
	for _, table := range all {
		if _, exists := seen[string(table)]; exists {
			continue
		}
		seen[string(table)] = struct{}{}
		result = append(result, append([]byte(nil), table...))
	}
	return result
}

func emptySQLValueRequirements(role authorityRoleRecord) []db.SQLValueRequirement {
	requirements := acmeNoSQL.ClassicSQLACMEValueRequirements()
	if role.Role == string(mtcAuthorityRole) {
		requirements = append(requirements, db.MTCSQLCRLValueRequirement(),
			db.SQLValueRequirement{
				Table:         ledger.NoSQLJournalTable(),
				RequiredBytes: database.MaxBoundedGetValueBytes,
			}, db.SQLValueRequirement{
				Table:         ledger.NoSQLACMEOrderTable(),
				RequiredBytes: ledger.MaxNoSQLACMEOrderBytes,
			})
		if role.LastLogNumber != 0 {
			for _, table := range ledger.NoSQLFamilyTables() {
				requirements = append(requirements, db.SQLValueRequirement{Table: table, RequiredBytes: database.MaxBoundedGetValueBytes})
			}
		}
	} else {
		requirements = append(requirements, db.ClassicSQLCAValueRequirements()...)
		requirements = append(requirements, db.ClassicExternalCAValueRequirements()...)
	}
	requirements = append(requirements, db.SharedSLHProofValueRequirements()...)
	maximum := make(map[string]int, len(requirements))
	result := make([]db.SQLValueRequirement, 0, len(requirements))
	for _, requirement := range requirements {
		name := string(requirement.Table)
		if previous, exists := maximum[name]; exists {
			if requirement.RequiredBytes > previous {
				maximum[name] = requirement.RequiredBytes
			}
			continue
		}
		maximum[name] = requirement.RequiredBytes
		result = append(result, db.SQLValueRequirement{
			Table: append([]byte(nil), requirement.Table...),
		})
	}
	for i := range result {
		result[i].RequiredBytes = maximum[string(result[i].Table)]
	}
	return result
}
