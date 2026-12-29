// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var authorityRoleTable = []byte("bigfoot_authority_role_v1")
var authorityRoleKey = []byte("authority")
var authorityEABIndexKey = []byte("eab-account-index-v1")
var authorityEABIndexComplete = []byte("complete")

type authorityRoleRecord struct {
	AuthorityID                string `json:"authorityId,omitempty"`
	LocalSchema                string `json:"localSchema,omitempty"`
	LocalIssuerHash            []byte `json:"localIssuerSHA256,omitempty"`
	KEMSchema                  string `json:"kemSchema,omitempty"`
	Version                    int    `json:"version"`
	RAIdentity                 string `json:"raIdentity,omitempty"`
	ExclusiveSQLAdmin          bool   `json:"exclusiveSQLAdmin,omitempty"`
	Role                       string `json:"role"`
	CAID                       []byte `json:"caId,omitempty"`
	MirrorID                   []byte `json:"mirrorId,omitempty"`
	CAPublicHash               []byte `json:"caPublicHash,omitempty"`
	MirrorPublicHash           []byte `json:"mirrorPublicHash,omitempty"`
	LogNumber                  uint16 `json:"logNumber,omitempty"`
	LastLogNumber              uint16 `json:"lastLogNumber,omitempty"`
	Origin                     string `json:"origin,omitempty"`
	ProvisionerID              string `json:"provisionerId,omitempty"`
	ViewDatabase               string `json:"viewDatabase,omitempty"`
	ViewDomainID               []byte `json:"viewDomainId,omitempty"`
	LifecycleStateDomainID     []byte `json:"lifecycleStateDomainId,omitempty"`
	LifecycleAnchorDomainID    []byte `json:"lifecycleAnchorDomainId,omitempty"`
	ViewTarget                 string `json:"viewTarget,omitempty"`
	ViewValueTarget            string `json:"viewValueTarget,omitempty"`
	LifecycleStateTarget       string `json:"lifecycleStateTarget,omitempty"`
	LifecycleStateValueTarget  string `json:"lifecycleStateValueTarget,omitempty"`
	LifecycleAnchorTarget      string `json:"lifecycleAnchorTarget,omitempty"`
	LifecycleAnchorValueTarget string `json:"lifecycleAnchorValueTarget,omitempty"`
}

func configuredAuthorityRole(cfg *config.Config,
	options *options,
) (authorityRoleRecord, error) {
	if err := cfg.ValidateMTCAuthorityID(); err != nil {
		return authorityRoleRecord{}, err
	}
	role, err := selectAuthorityRole(cfg, options)
	if err != nil {
		return authorityRoleRecord{}, err
	}
	if err := cfg.ValidateExclusiveSQLAdmin(); err != nil {
		return authorityRoleRecord{}, err
	}
	record := authorityRoleRecord{Version: 2, Role: string(role)}
	if cfg.DB != nil && !isSQLAuthorityStore(cfg.DB) {
		record.LocalSchema = "bigfoot-local-1"
		if !role.isMTC() {
			if err := bindLocalAuthority(cfg, &record); err != nil {
				return authorityRoleRecord{}, err
			}
		}
	}
	if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.ExclusiveSQLAdmin {
		if role.isMTC() || options.linkedCAToken != "" {
			return authorityRoleRecord{}, errors.New("exclusive SQL administration requires a standalone classical authority")
		}
		record.ExclusiveSQLAdmin = true
	}
	if !role.isMTC() {
		if cfg.ACMEPoP != nil {
			if cfg.AuthorityConfig == nil {
				return authorityRoleRecord{}, errors.New("KEM store requires an authority identifier")
			}
			id, parseErr := uuid.Parse(cfg.AuthorityConfig.AuthorityID)
			if parseErr != nil || id == uuid.Nil || id.String() != cfg.AuthorityConfig.AuthorityID {
				return authorityRoleRecord{}, errors.New("KEM store requires a stable canonical authority UUID")
			}
			record.KEMSchema = "bigfoot-kem-1"
			record.CAID = []byte(id.String())
		}
		if cfg.RAOperations != nil {
			record.RAIdentity = cfg.AuthorityConfig.AuthorityID
		}
		if isSQLAuthorityStore(cfg.DB) {
			if cfg.AuthorityConfig == nil {
				return authorityRoleRecord{}, errors.New("SQL classic authority ID is absent")
			}
			id := cfg.AuthorityConfig.AuthorityID
			parsed, err := uuid.Parse(id)
			if err != nil || parsed == uuid.Nil || parsed.String() != id {
				return authorityRoleRecord{}, errors.New("SQL classic authority ID must be a canonical assigned UUID")
			}
			record.CAID = []byte(parsed.String())
		}
		return record, nil
	}
	if cfg.MTC == nil {
		return authorityRoleRecord{}, errors.New("MTC role requires the configured authority profile")
	}
	if err := cfg.MTC.ValidateLogFamily(cfg.DB); err != nil {
		return authorityRoleRecord{}, err
	}
	record.AuthorityID = cfg.AuthorityConfig.AuthorityID
	record.CAID = append([]byte(nil), cfg.MTC.CAID...)
	caKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
	if err != nil {
		return authorityRoleRecord{}, fmt.Errorf("MTC CA trust key: %w", err)
	}
	mirrorKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.MirrorPublic)
	if err != nil {
		return authorityRoleRecord{}, fmt.Errorf("MTC mirror trust key: %w", err)
	}
	if _, _, err := certificate.CosignerIdentities(caKey, mirrorKey); err != nil {
		return authorityRoleRecord{}, fmt.Errorf("MTC cosigner separation: %w", err)
	}
	record.MirrorID = append([]byte(nil), cfg.MTC.MirrorID...)
	caHash := sha256.Sum256(cfg.MTC.CAPublic)
	mirrorHash := sha256.Sum256(cfg.MTC.MirrorPublic)
	record.CAPublicHash = caHash[:]
	record.MirrorPublicHash = mirrorHash[:]
	record.LogNumber = cfg.MTC.LogNumber
	record.LastLogNumber = cfg.MTC.LastLogNumber
	record.ProvisionerID = cfg.MTC.ProvisionerID
	if isSQLAuthorityStore(cfg.DB) {
		if cfg.MTC.ViewStore == nil ||
			cfg.MTC.ViewStore.Database == "" {
			return authorityRoleRecord{}, errors.New("MTC SQL view store is absent")
		}
		record.ViewDatabase = cfg.MTC.ViewStore.Database
	} else {
		if cfg.MTC.ViewStore == nil {
			return authorityRoleRecord{}, errors.New("MTC local view store is absent")
		}
		record.ViewTarget, record.ViewValueTarget, err =
			config.CanonicalMTCLocalStorePaths(cfg.MTC.ViewStore)
		if err != nil {
			return authorityRoleRecord{}, err
		}
		if lifecycle := cfg.MTC.Lifecycle; lifecycle != nil {
			if lifecycle.StateStore == nil || lifecycle.AnchorStore == nil {
				return authorityRoleRecord{}, errors.New("MTC local lifecycle stores are absent")
			}
			record.LifecycleStateTarget,
				record.LifecycleStateValueTarget, err =
				config.CanonicalMTCLocalStorePaths(lifecycle.StateStore)
			if err != nil {
				return authorityRoleRecord{}, err
			}
			record.LifecycleAnchorTarget,
				record.LifecycleAnchorValueTarget, err =
				config.CanonicalMTCLocalStorePaths(lifecycle.AnchorStore)
			if err != nil {
				return authorityRoleRecord{}, err
			}
		}
	}
	if len(record.CAID) == 0 || len(record.MirrorID) == 0 ||
		bytes.Equal(record.CAID, record.MirrorID) ||
		len(record.CAPublicHash) != sha256.Size ||
		len(record.MirrorPublicHash) != sha256.Size ||
		bytes.Equal(record.CAPublicHash, record.MirrorPublicHash) {
		return authorityRoleRecord{}, errors.New("MTC trust identity is invalid")
	}
	record.Origin, err = certificate.LogOrigin(record.CAID,
		record.LogNumber)
	if err != nil {
		return authorityRoleRecord{}, fmt.Errorf("MTC authority identity: %w", err)
	}
	return record, nil
}

func isSQLAuthorityStore(cfg *db.Config) bool {
	if cfg == nil {
		return false
	}
	scope, err := nosql.DriverScope(cfg.Type)
	return err == nil && scope == database.SharedTransactions
}

func ensureAuthorityRole(store *db.DB, cfg *config.Config,
	options *options,
) error {
	if store == nil || store.DB == nil || cfg == nil || options == nil {
		return errors.New("authority role store is unavailable")
	}
	if err := validateLocalBootstrap(cfg, options); err != nil {
		return err
	}
	want, err := configuredAuthorityRole(cfg, options)
	if err != nil {
		return err
	}
	if err := acmeNoSQL.CheckOrderV3Available(); err != nil {
		return err
	}
	want.Version = 3
	v3Encoded, err := json.Marshal(want)
	if err != nil {
		return err
	}
	var previous []byte
	var initialLimits acmeNoSQL.OrderV3Limits
	var familyDomain uuid.UUID
	if isSQLAuthorityStore(cfg.DB) {
		if err := store.CreateTable(authorityRoleTable); err != nil {
			return fmt.Errorf("authority role table is unavailable: %w", err)
		}
		previous, err = store.GetBounded(authorityRoleTable,
			authorityRoleKey, 4096)
	} else {
		previous, err = store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
		if database.IsErrNotFound(err) {
			if !options.initializingLocalStore() {
				return errors.New("local authority store is not initialized; restore the original store before starting")
			}
			if checkErr := ensureUnusedLocalAuthorityStore(store); checkErr != nil {
				return checkErr
			}
			if want.Role == string(mtcAuthorityRole) {
				if cfg.MTC.LastLogNumber != 0 {
					var checkErr error
					familyDomain, checkErr = prepareNewLocalMTCFamily(cfg)
					if checkErr != nil {
						return checkErr
					}
				} else {
					if checkErr := ensureNewLocalMTCAuthority(cfg, want.Origin); checkErr != nil {
						return checkErr
					}
				}
			}
			limits, checkErr := configuredOrderV3Limits(cfg.ACMEOrderLimits)
			if checkErr != nil {
				return checkErr
			}
			initialLimits = limits
			if checkErr := store.CreateTable(authorityRoleTable); checkErr != nil {
				return fmt.Errorf("create local authority role table: %w", checkErr)
			}
			if checkErr := ensureEmptyLocalAuthorityTables(store); checkErr != nil {
				return checkErr
			}
		}
	}
	if err == nil {
		if options.initializingLocalStore() {
			return errors.New("local authority store is already initialized")
		}
		if isSQLAuthorityStore(cfg.DB) && want.Role == string(mtcAuthorityRole) {
			ids, decodeErr := decodeMTCSQLDomainIDs(previous,
				cfg.MTC.Lifecycle != nil)
			if decodeErr != nil {
				return decodeErr
			}
			want.ViewDomainID = append([]byte(nil), ids.View[:]...)
			if cfg.MTC.Lifecycle != nil {
				want.LifecycleStateDomainID = append([]byte(nil), ids.State[:]...)
				want.LifecycleAnchorDomainID = append([]byte(nil), ids.Anchor[:]...)
			}
			v3Encoded, err = json.Marshal(want)
			if err != nil {
				return err
			}
		}
		if !bytes.Equal(previous, v3Encoded) {
			return errors.New("configured authority role or MTC identity differs from durable role")
		}
		if cfg.MTC != nil && cfg.MTC.LastLogNumber != 0 {
			if _, err := openConfiguredMTCFamily(context.Background(), store, cfg.MTC); err != nil {
				return fmt.Errorf("MTC family catalog: %w", err)
			}
		}
		if cfg.ACMEPoP != nil {
			if err := acmeNoSQL.CheckPoPMetadata(store); err != nil {
				return err
			}
		}
		if !isSQLAuthorityStore(cfg.DB) {
			if err := ensureExistingLocalAuthorityTables(store,
				want.Role == string(mtcAuthorityRole)); err != nil {
				return err
			}
			if err := acmeNoSQL.CheckOrderV3Marker(store); err != nil {
				return errors.New("local ACME order schema marker is unavailable")
			}
		}
		if isSQLAuthorityStore(cfg.DB) {
			inspector, ok := store.DB.(interface {
				TableExists([]byte) (bool, error)
				HasAny([]byte) (bool, error)
			})
			if !ok {
				return errors.New("SQL initialization marker cannot be inspected")
			}
			exists, err := inspector.TableExists(emptySQLInitTable)
			if err != nil || !exists {
				return errors.New("SQL initialization marker table is unavailable")
			}
			occupied, err := inspector.HasAny(emptySQLInitTable)
			if err != nil || occupied {
				return errors.New("SQL initialization remains pending or inconsistent")
			}
		}
		var acmeStore *acmeNoSQL.DB
		if isSQLAuthorityStore(cfg.DB) {
			acmeStore, err = acmeNoSQL.New(store)
		} else {
			acmeStore, err = acmeNoSQL.NewForExistingAuthority(store)
		}
		if err != nil {
			return errors.New("ACME order store is unavailable")
		}
		v3Active, err := acmeStore.ClassicOrderV3Active()
		if err != nil || !v3Active {
			return errors.New("authority role and ACME order schema marker disagree")
		}
		if v3Active && isSQLAuthorityStore(cfg.DB) {
			if err := acmeStore.EnsureClassicSQLACMECapacity(false); err != nil {
				return fmt.Errorf("ACME SQL value capacity: %w", err)
			}
			if want.Role == string(mtcAuthorityRole) {
				maxCRLBytes := 0
				if cfg.MTC != nil {
					maxCRLBytes = cfg.MTC.MaxCRLBytes
				} else if options.mtc != nil {
					maxCRLBytes = options.mtc.Runtime.Trust.MaxCRLBytes
				}
				if err := store.EnsureMTCSQLCRLCapacity(maxCRLBytes, false); err != nil {
					return fmt.Errorf("MTC SQL CRL capacity: %w", err)
				}
			} else {
				if err := store.EnsureClassicSQLCAStoreCapacity(false); err != nil {
					return fmt.Errorf("CA SQL value capacity: %w", err)
				}
				if err := store.EnsureClassicExternalCAStoreCapacity(false); err != nil {
					return fmt.Errorf("external CA SQL value capacity: %w", err)
				}
			}
		}
		if isSQLAuthorityStore(cfg.DB) {
			marker, err := store.Get(authorityRoleTable, authorityEABIndexKey)
			if err != nil || !bytes.Equal(marker, authorityEABIndexComplete) {
				return errors.New("SQL EAB account index is unavailable")
			}
		}
		return nil
	}
	if !database.IsErrNotFound(err) {
		return fmt.Errorf("read authority role: %w", err)
	}
	if store.SQLSchemaValidationOnly() || isSQLAuthorityStore(cfg.DB) {
		return errors.New("SQL authority role is absent; initialize the new schema offline")
	}
	// Publish the role only after the complete authority schema exists. The
	// inventory includes proof tables even when the profile does not use them.
	// A failed local DDL step leaves initialization incomplete for offline repair.
	for _, table := range db.AuthorityTableNames() {
		if err := store.CreateTable(table); err != nil {
			return fmt.Errorf("prepare local authority table %s: %w", table, err)
		}
	}
	for _, table := range adminNoSQL.TableNames() {
		if err := store.CreateTable(table); err != nil {
			return fmt.Errorf("prepare local administration table %s: %w", table, err)
		}
	}
	acmeStore, err := acmeNoSQL.New(store)
	if err != nil {
		return err
	}
	if want.Role == string(mtcAuthorityRole) {
		if cfg.MTC.LastLogNumber != 0 {
			return initializeEmptyLocalMTCFamily(store, cfg.MTC, initialLimits, familyDomain, v3Encoded)
		}
		return initializeEmptyLocalMTCAuthority(store, initialLimits,
			authorityRoleTable, authorityRoleKey, v3Encoded, want.Origin)
	}
	return acmeStore.InitializeEmptyAuthorityOrders(context.Background(), initialLimits, authorityRoleTable, authorityRoleKey, v3Encoded, cfg.ACMEPoP)
}

func decodeMTCSQLDomainIDs(encoded []byte,
	lifecycle bool,
) (MTCSQLDomainIDs, error) {
	var ids MTCSQLDomainIDs
	if len(encoded) == 0 || len(encoded) > 4096 {
		return ids, errors.New("SQL MTC authority role size is invalid")
	}
	var role authorityRoleRecord
	if err := json.Unmarshal(encoded, &role); err != nil ||
		role.Version != 3 || role.Role != string(mtcAuthorityRole) ||
		len(role.ViewDomainID) != sha256.Size {
		return ids, errors.New("SQL MTC authority role is malformed")
	}
	copy(ids.View[:], role.ViewDomainID)
	if len(role.LifecycleStateDomainID) != 0 ||
		len(role.LifecycleAnchorDomainID) != 0 {
		if len(role.LifecycleStateDomainID) != sha256.Size ||
			len(role.LifecycleAnchorDomainID) != sha256.Size {
			return ids, errors.New("SQL MTC lifecycle domain IDs are malformed")
		}
		copy(ids.State[:], role.LifecycleStateDomainID)
		copy(ids.Anchor[:], role.LifecycleAnchorDomainID)
	}
	if err := ids.validate(lifecycle); err != nil {
		return ids, err
	}
	return ids, nil
}

func ensureNewLocalMTCAuthority(cfg *config.Config, origin string) error {
	if cfg == nil || cfg.MTC == nil || cfg.MTC.ViewStore == nil ||
		cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB) != nil {
		return errors.New("MTC local store configuration is invalid")
	}
	viewConfig := cfg.MTC.ViewStore
	view, err := db.OpenForRole(viewConfig)
	if err != nil {
		return err
	}
	inspector, ok := view.DB.(interface {
		HasNoTablesOrKeys() (bool, error)
		HasOnlyTable([]byte) (bool, error)
	})
	if !ok {
		return errors.Join(errors.New("MTC local view inventory is unavailable"),
			view.Shutdown())
	}
	empty, inventoryErr := inspector.HasNoTablesOrKeys()
	if inventoryErr != nil {
		return errors.Join(inventoryErr, view.Shutdown())
	}
	if !empty {
		return errors.Join(errors.New("MTC local view is already initialized without an authority role; inspect both stores offline"),
			view.Shutdown())
	}
	if err := view.CreateTable(cosign.NoSQLViewTable()); err != nil {
		return errors.Join(err, view.Shutdown())
	}
	initial := new(database.Tx)
	if err := cosign.AddInitialNoSQLViewState(initial, origin); err != nil {
		return errors.Join(err, view.Shutdown())
	}
	if err := view.Update(initial); err != nil {
		return errors.Join(errors.New("MTC local view genesis is uncertain"),
			view.Shutdown())
	}
	onlyView, inventoryErr := inspector.HasOnlyTable(cosign.NoSQLViewTable())
	if inventoryErr != nil || !onlyView {
		return errors.Join(errors.New("MTC local view contains other tables"),
			inventoryErr, view.Shutdown())
	}
	verifyErr := cosign.EmptyNoSQLViewReady(view, origin)
	return errors.Join(verifyErr, view.Shutdown())
}

func ensureUnusedLocalAuthorityStore(store *db.DB) error {
	if store == nil || store.DB == nil {
		return errors.New("local authority store is unavailable")
	}
	wholeStore, ok := store.DB.(interface {
		HasNoTablesOrKeys() (bool, error)
	})
	if !ok {
		return errors.New("local store cannot prove that the authority is new")
	}
	empty, err := wholeStore.HasNoTablesOrKeys()
	if err != nil || !empty {
		return errors.New("local store contains unexpected data or tables")
	}
	return nil
}

func ensureExistingLocalAuthorityTables(store *db.DB, mtc bool) error {
	if store == nil || store.DB == nil {
		return errors.New("local authority store is unavailable")
	}
	inspector, ok := store.DB.(interface {
		TableExists([]byte) (bool, error)
	})
	if !ok {
		return errors.New("existing local authority table inventory is unavailable")
	}
	for _, group := range [][][]byte{
		{authorityRoleTable},
		db.AuthorityTableNames(),
		acmeNoSQL.TableNames(),
		adminNoSQL.TableNames(),
	} {
		for _, table := range group {
			exists, err := inspector.TableExists(table)
			if err != nil || !exists {
				return fmt.Errorf("local authority table %s is absent or unavailable", table)
			}
		}
	}
	if mtc {
		for _, table := range [][]byte{
			ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable(),
		} {
			exists, err := inspector.TableExists(table)
			if err != nil || !exists {
				return fmt.Errorf("local MTC table %s is absent or unavailable", table)
			}
		}
	}
	return nil
}

func ensureEmptyLocalAuthorityTables(store *db.DB) error {
	if store == nil || store.DB == nil {
		return errors.New("local authority store is unavailable")
	}
	wholeStore, ok := store.DB.(interface {
		HasOnlyEmptyRoleTable([]byte) (bool, error)
	})
	if !ok {
		return errors.New("local store cannot prove that the authority is new")
	}
	empty, err := wholeStore.HasOnlyEmptyRoleTable(authorityRoleTable)
	if err != nil || !empty {
		return errors.New("local store contains unexpected data or tables")
	}
	return nil
}
