// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

// The shared family retains the authority's existing nosql owner session.
// Only the independent signing view is opened here. No driver connection,
// persistent coordination, service or retry is introduced by this selector.
func openMTCSharedFamilyRuntime(ctx context.Context, cfg *config.Config, database acme.DB,
	options mtcOptions, owner *db.DB,
) (selected *mtcFamilyRuntime, viewStore *db.DB, err error) {
	if ctx == nil || cfg == nil || cfg.MTC == nil || owner == nil || !owner.SQLSchemaValidationOnly() {
		return nil, nil, errMTCServices
	}
	acmeStore, ok := database.(*acmeNoSQL.DB)
	if !ok || !acmeStore.SharesAuthorityStore(owner) {
		return nil, nil, errMTCServices
	}
	roleWire, err := owner.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return nil, nil, err
	}
	domains, err := decodeMTCSQLDomainIDs(roleWire, options.Lifecycle != nil)
	if err != nil {
		return nil, nil, err
	}
	if err := preflightMTCSQLDomains(ctx, cfg, domains); err != nil {
		return nil, nil, err
	}
	origin, err := certificate.LogOrigin(cfg.MTC.CAID, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := owner.EnableSQLMTCContinuity(origin, authorityRoleTable, authoritySQLContinuityKey); err != nil {
		return nil, nil, err
	}
	familyConfig, err := configuredMTCFamily(cfg.MTC)
	if err != nil {
		return nil, nil, err
	}
	family, err := ledger.OpenFencedNoSQLFamily(ctx, owner, familyConfig)
	if err != nil {
		return nil, nil, err
	}
	identity, _, err := family.Current(ctx)
	if err != nil {
		return nil, nil, err
	}
	domain, err := mtcFamilyDomain(domains.View)
	if err != nil || identity.Domain != domain {
		return nil, nil, errors.Join(errMTCServices, err)
	}
	viewConfig, err := configuredMTCFamilyView(cfg.MTC, identity)
	if err != nil {
		return nil, nil, err
	}
	viewStore, err = db.OpenForRole(cfg.MTC.ViewStore)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, viewStore.Shutdown())
			viewStore = nil
		}
	}()
	authorityTarget, err := owner.SQLMigrationTargetIdentity(ctx)
	if err != nil || len(authorityTarget) == 0 || len(authorityTarget) > 4096 {
		return nil, viewStore, errMTCServices
	}
	viewTarget, err := viewStore.SQLMigrationTargetIdentity(ctx)
	if err != nil || len(viewTarget) == 0 || len(viewTarget) > 4096 || bytes.Equal(authorityTarget, viewTarget) {
		return nil, viewStore, errMTCServices
	}
	actual, err := readMTCSQLDomainID(viewStore)
	if err != nil || actual != domains.View {
		return nil, viewStore, errMTCServices
	}
	views, err := cosign.OpenFencedFamilyViews(ctx, viewStore, viewConfig)
	if err != nil {
		return nil, viewStore, err
	}
	selected, err = prepareMTCFamilyCatalog(ctx, owner, views, cfg, options, family)
	if err != nil {
		return nil, viewStore, err
	}
	selected.fenced = func(callCtx context.Context, options mtcOptions) (mtcruntime.FencedOptions, error) {
		origin, err := certificate.LogOrigin(options.Runtime.Trust.CAID, options.Runtime.Trust.LogNumber)
		if err != nil {
			return mtcruntime.FencedOptions{}, err
		}
		effects, err := owner.NewMTCSQLJournalEffectClaimer(authorityRoleTable, origin)
		if err != nil {
			return mtcruntime.FencedOptions{}, err
		}
		journal, err := family.Journal(callCtx, options.Runtime.Trust.LogNumber,
			options.Runtime.Trust.Limits.MaxCertificateBytes, options.Runtime.Trust.Limits.MaxCertificateBytes)
		if err != nil {
			return mtcruntime.FencedOptions{}, err
		}
		return mtcruntime.FencedOptions{
			Effects: effects, OwnerMutex: &selected.effectsMu,
			CompletionClaims: func(ctx context.Context, request [32]byte) (issuer.CompletionEffectClaimer, error) {
				if ctx == nil || ctx.Err() != nil {
					return nil, errMTCServices
				}
				ref, found, err := journal.ACMEOrderByRequestID(request)
				if err != nil || !found {
					return nil, errors.Join(errMTCServices, err)
				}
				return acmeStore.NewMTCCompletionEffectClaimer(ctx, ref, owner, effects)
			},
			CheckpointStoreFactory: func(openJournal mtcruntime.Journal, view mtcruntime.View,
				guard transport.GuardClient, mirror transport.MirrorClient,
			) (worker.FencedCheckpointStore, error) {
				bound, ok := openJournal.(*ledger.NoSQLJournal)
				if !ok || family.CheckJournal(callCtx, bound) != nil || guard.LogNumber != options.Runtime.Trust.LogNumber || mirror.Origin != origin {
					return nil, errMTCServices
				}
				return newMTCSQLCheckpointStore(owner, cfg, openJournal, view, guard, mirror, roleWire)
			},
			MaxPayloadBytes: options.MaxPayloadBytes, MaxLandmarkScanEntries: options.Runtime.MaxEntries,
		}, nil
	}
	if err := acmeStore.BindMTCFamily(ctx, family); err != nil {
		return nil, viewStore, err
	}
	return selected, viewStore, nil
}
