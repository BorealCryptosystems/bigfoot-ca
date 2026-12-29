// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
)

func configuredMTCFamily(source *config.MTCConfig) (ledger.NoSQLFamilyConfig, error) {
	if source == nil || source.LastLogNumber == 0 || source.ValidateLogRange() != nil {
		return ledger.NoSQLFamilyConfig{}, errors.New("MTC family configuration is unavailable")
	}
	return ledger.NoSQLFamilyConfig{
		CAID:         source.CAID,
		CAPublicHash: sha256.Sum256(source.CAPublic),
		Last:         source.LastLogNumber,
		Capacity:     source.MaxEntries,
	}, nil
}

func configuredMTCFamilyView(source *config.MTCConfig, identity ledger.NoSQLFamilyIdentity) (cosign.FamilyViewConfig, error) {
	family, err := configuredMTCFamily(source)
	if err != nil {
		return cosign.FamilyViewConfig{}, err
	}
	origin, err := certificate.LogOrigin(source.CAID, 1)
	if err != nil {
		return cosign.FamilyViewConfig{}, err
	}
	return cosign.FamilyViewConfig{
		FirstOrigin:  origin,
		FamilyHash:   identity.Hash,
		CAPublicHash: family.CAPublicHash,
		Last:         family.Last,
		Capacity:     family.Capacity,
	}, nil
}

// Prepare the independent view before the authority publishes its role or
// catalog. A new explicit bootstrap requires a fresh view store; an existing
// orphan is reported for inspection, never adopted with a new family UUID.
func prepareNewLocalMTCFamily(cfg *config.Config) (domain uuid.UUID, err error) {
	if cfg == nil || cfg.MTC == nil || cfg.MTC.ViewStore == nil {
		return uuid.Nil, errors.New("MTC local family configuration is invalid")
	}
	if err := cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB); err != nil {
		return uuid.Nil, fmt.Errorf("MTC local family configuration: %w", err)
	}
	family, err := configuredMTCFamily(cfg.MTC)
	if err != nil {
		return uuid.Nil, err
	}
	domain, err = uuid.NewRandom()
	if err != nil {
		return uuid.Nil, err
	}
	identity, err := family.Identity(domain)
	if err != nil {
		return uuid.Nil, err
	}
	viewConfig, err := configuredMTCFamilyView(cfg.MTC, identity)
	if err != nil {
		return uuid.Nil, err
	}
	view, err := db.OpenForRole(cfg.MTC.ViewStore)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { err = errors.Join(err, view.Shutdown()) }()
	inspector, ok := view.DB.(interface{ HasNoTablesOrKeys() (bool, error) })
	if !ok {
		return uuid.Nil, errors.New("MTC family view inventory is unavailable")
	}
	empty, err := inspector.HasNoTablesOrKeys()
	if err != nil || !empty {
		return uuid.Nil, errors.Join(errors.New("MTC family view is not new; inspect both stores offline"), err)
	}
	for _, table := range cosign.NoSQLFamilyViewTables() {
		if err := view.CreateTable(table); err != nil {
			return uuid.Nil, err
		}
	}
	views, err := cosign.InitializeLocalFamilyViews(context.Background(), view, viewConfig)
	if err != nil {
		return uuid.Nil, fmt.Errorf("MTC family view publication is uncertain: %w", err)
	}
	if err := views.Empty(context.Background(), 1); err != nil {
		return uuid.Nil, err
	}
	return domain, nil
}

func initializeEmptyLocalMTCFamily(store *db.DB, source *config.MTCConfig,
	limits acmeNoSQL.OrderV3Limits, domain uuid.UUID, role []byte,
) error {
	family, err := configuredMTCFamily(source)
	if err != nil || store == nil || store.DB == nil {
		return errors.Join(errors.New("MTC family authority is unavailable"), err)
	}
	for _, table := range ledger.NoSQLFamilyTables() {
		if err := store.CreateTable(table); err != nil {
			return err
		}
	}
	publication, _, err := acmeNoSQL.BuildEmptyOrdersV3Tx(limits, authorityRoleTable, authorityRoleKey, role)
	if err != nil {
		return err
	}
	shared := append(acmeNoSQL.TableNames(), authorityRoleTable)
	_, err = ledger.InitializeLocalNoSQLFamily(context.Background(), store, family, domain, shared, publication)
	return err
}

func openConfiguredMTCFamily(ctx context.Context, store *db.DB, source *config.MTCConfig) (*ledger.NoSQLFamily, error) {
	if store == nil || store.DB == nil {
		return nil, errors.New("MTC family authority is unavailable")
	}
	configuration, err := configuredMTCFamily(source)
	if err != nil {
		return nil, err
	}
	family, err := ledger.OpenLocalNoSQLFamily(ctx, store, configuration)
	if err != nil {
		return nil, err
	}
	_, number, err := family.Current(ctx)
	if err != nil {
		return nil, err
	}
	limit := certificate.DefaultLimits().MaxCertificateBytes
	if _, err := family.Journal(ctx, number, limit, limit); err != nil {
		return nil, err
	}
	return family, nil
}
