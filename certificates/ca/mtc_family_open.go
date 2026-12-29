// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
)

// Open only existing family stores, borrowing the authority owner shared with
// ACME. The caller owns the returned independent view handle. No service is
// started and no signer or peer is called. ACME is bound only after all checks;
// an error leaves any preexisting binding unchanged.
func openMTCLocalFamilyRuntime(ctx context.Context, cfg *config.Config,
	database acme.DB, options mtcOptions, owner *authoritydb.DB,
) (selected *mtcFamilyRuntime, viewStore *authoritydb.DB, err error) {
	if ctx == nil || cfg == nil || cfg.MTC == nil || cfg.MTC.ViewStore == nil ||
		owner == nil || options.Runtime.JournalPath != "" || options.Runtime.ViewPath != "" {
		return nil, nil, errMTCServices
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB); err != nil {
		return nil, nil, err
	}
	acmeStore, ok := database.(*acmeNoSQL.DB)
	if !ok || !acmeStore.SharesAuthorityStore(owner) {
		return nil, nil, errMTCServices
	}
	family, err := openConfiguredMTCFamily(ctx, owner, cfg.MTC)
	if err != nil {
		return nil, nil, err
	}
	identity, _, err := family.Current(ctx)
	if err != nil {
		return nil, nil, err
	}
	viewConfig, err := configuredMTCFamilyView(cfg.MTC, identity)
	if err != nil {
		return nil, nil, err
	}
	viewStore, err = openMTCLocalViewStore(cfg.MTC.ViewStore, cosign.NoSQLFamilyViewTables()...)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, viewStore.Shutdown())
			viewStore = nil
		}
	}()
	views, err := cosign.OpenLocalFamilyViews(ctx, viewStore, viewConfig)
	if err != nil {
		return nil, viewStore, err
	}
	selected, err = prepareMTCFamilyRuntime(ctx, owner, views, cfg, options)
	if err != nil {
		return nil, viewStore, err
	}
	if err := acmeStore.BindMTCFamily(ctx, selected.family); err != nil {
		return nil, viewStore, err
	}
	return selected, viewStore, nil
}
