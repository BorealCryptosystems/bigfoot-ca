// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

// V3IndexSQLMaintenance identifies an offline SQL maintenance connection and
// the complete inventory of CA login principals excluded by the operator.
// WriterPrincipals must include every principal that can write this authority,
// including accounts used by current v3 binaries. The driver verifies only
// this inventory; the operator must separately stop signers and take a backup.
type V3IndexSQLMaintenance struct {
	Database         *db.Config
	Principal        string
	WriterPrincipals []string
}

type sqlSchemaInspector interface {
	TableExists([]byte) (bool, error)
}

// SLHIndexSQLMaintenance is retained as the public name used by the SLH
// processing-result index tool.
type SLHIndexSQLMaintenance = V3IndexSQLMaintenance

// AuditSLHProcessingIndexOffline inventories the compact SLH result index on
// an exclusively opened authority store. Repair adds only a missing index row
// bound to an exact durable result; it neither signs nor changes an order.
// SQL callers must supply a separate maintenance identity and exclude all CA
// writer principals. No listener or authority signer is constructed.
func AuditSLHProcessingIndexOffline(ctx context.Context, cfg *config.Config,
	repair bool, maintenance *SLHIndexSQLMaintenance,
) (err error) {
	return auditV3IndexOffline(ctx, cfg, maintenance,
		func(store *acmeNoSQL.DB) error {
			return store.AuditSLHProcessingIndex(ctx, repair)
		})
}

// AuditOrderV3CompactIndexOffline checks both sides of the compact account
// index on an exclusively owned v3 store. Repair adds only proven missing
// entries and leaves every conflicting or orphaned row untouched.
func AuditOrderV3CompactIndexOffline(ctx context.Context, cfg *config.Config,
	repair bool, maintenance *SLHIndexSQLMaintenance,
) error {
	return auditV3IndexOffline(ctx, cfg, maintenance,
		func(store *acmeNoSQL.DB) error {
			return store.AuditOrderV3CompactIndex(ctx, repair)
		})
}

func auditV3IndexOffline(ctx context.Context, cfg *config.Config,
	maintenance *SLHIndexSQLMaintenance,
	audit func(*acmeNoSQL.DB) error,
) (err error) {
	if err := acmeNoSQL.CheckOrderV3Available(); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || cfg == nil || cfg.DB == nil {
		return errors.New("offline SLH index audit configuration is invalid")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		return errors.New("configured authority role is invalid")
	}
	role.Version = 3
	expectedRole, err := json.Marshal(role)
	if err != nil {
		return errors.New("configured authority role cannot be encoded")
	}
	if !isSQLAuthorityStore(cfg.DB) {
		if maintenance != nil {
			return errors.New("SQL maintenance options require a SQL authority")
		}
		switch strings.ToLower(cfg.DB.Type) {
		case "bbolt", "badger", "badgerv1", "badgerv2":
		default:
			return errors.New("offline v3 index audit needs a supported persistent store")
		}
		before, err := checkLocalSLHIndexStorePath(cfg.DB.DataSource)
		if err != nil {
			return err
		}
		store, openErr := openRoleStore(cfg.DB, false)
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, store.Shutdown()) }()
		after, statErr := os.Lstat(cfg.DB.DataSource)
		if statErr != nil || !after.Mode().IsRegular() &&
			!after.IsDir() || !os.SameFile(before, after) {
			return errors.New("local authority path changed during open")
		}
		if err := checkSLHIndexAuditRoleAndMarker(store, expectedRole); err != nil {
			return err
		}
		if cfg.ACMEPoP != nil {
			if err := CheckKEMStore(store, cfg); err != nil {
				return err
			}
		}
		acmeStore, err := acmeNoSQL.NewForOfflineV3IndexAudit(
			ctx, store, "", nil)
		if err != nil {
			return err
		}
		return audit(acmeStore)
	}
	if maintenance == nil || maintenance.Database == nil ||
		!isSQLAuthorityStore(maintenance.Database) ||
		!strings.EqualFold(cfg.DB.Type, maintenance.Database.Type) ||
		cfg.DB.Database == "" ||
		cfg.DB.Database != maintenance.Database.Database ||
		maintenance.Principal == "" ||
		len(maintenance.WriterPrincipals) == 0 {
		return errors.New("offline SQL v3 index audit needs a separate maintenance identity and writer inventory")
	}
	return auditSQLV3Index(ctx, expectedRole, maintenance, audit)
}

func checkLocalSLHIndexStorePath(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("local authority path must be absolute")
	}
	if _, err := maintenancecli.PrivateOutputParent(path); err != nil {
		return nil, errors.New("local authority parent must be private")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || runtime.GOOS == "windows" &&
		!strings.EqualFold(filepath.Clean(path), filepath.Clean(resolved)) ||
		runtime.GOOS != "windows" &&
			filepath.Clean(path) != filepath.Clean(resolved) {
		return nil, errors.New("local authority path cannot contain a symbolic link")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() && !info.IsDir() {
		return nil, errors.New("existing local authority store is unavailable")
	}
	return info, nil
}

func checkSLHIndexAuditRoleAndMarker(store *db.DB,
	expectedRole []byte,
) error {
	actualRole, err := store.GetBounded(authorityRoleTable,
		authorityRoleKey, 4096)
	if err != nil || !bytes.Equal(actualRole, expectedRole) {
		return errors.New("durable authority role differs from configured v3 role")
	}
	return acmeNoSQL.CheckOrderV3Marker(store)
}

func auditSQLV3Index(ctx context.Context,
	expectedRole []byte, maintenance *SLHIndexSQLMaintenance,
	audit func(*acmeNoSQL.DB) error,
) (err error) {
	// The first handle performs read-only checks before any constructor is
	// allowed to create a missing ACME table.
	preflight, err := db.OpenForRole(maintenance.Database)
	if err != nil {
		return err
	}
	if err := preflight.VerifySQLLegacyWriterExclusion(ctx,
		maintenance.Principal, maintenance.WriterPrincipals); err != nil {
		return errors.Join(err, preflight.Shutdown())
	}
	target, err := preflight.SQLMigrationTargetIdentity(ctx)
	if err != nil {
		return errors.Join(err, preflight.Shutdown())
	}
	if err := checkSLHIndexAuditRoleAndMarker(preflight,
		expectedRole); err != nil {
		return errors.Join(err, preflight.Shutdown())
	}
	if err := preflight.Shutdown(); err != nil {
		return err
	}
	// Both audit and repair use existing tables. Repair changes only bounded
	// index rows under CAS; it must not acquire schema-creation privileges.
	store, err := db.OpenForRole(maintenance.Database)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	if err := store.VerifySQLLegacyWriterExclusion(ctx,
		maintenance.Principal, maintenance.WriterPrincipals); err != nil {
		return err
	}
	actualTarget, err := store.SQLMigrationTargetIdentity(ctx)
	if err != nil || !bytes.Equal(target, actualTarget) {
		return errors.New("SQL authority target changed before v3 index audit")
	}
	if err := checkSLHIndexAuditRoleAndMarker(store,
		expectedRole); err != nil {
		return err
	}
	inspector, ok := store.DB.(sqlSchemaInspector)
	if !ok {
		return errors.New("SQL driver cannot inspect ACME tables")
	}
	for _, table := range acmeNoSQL.TableNames() {
		exists, inspectErr := inspector.TableExists(table)
		if inspectErr != nil || !exists {
			return errors.New("SQL ACME schema is incomplete")
		}
	}
	acmeStore, err := acmeNoSQL.NewForOfflineV3IndexAudit(ctx,
		store, maintenance.Principal, maintenance.WriterPrincipals)
	if err != nil {
		return err
	}
	return audit(acmeStore)
}
