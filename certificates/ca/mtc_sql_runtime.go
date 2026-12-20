// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

// openMTCSQLRuntime uses the pinned authority SQL store for ACME, journal,
// effects and checkpoint confirmation. The signing view is an independently
// restorable database with the same driver. The caller owns viewStore on
// success and must close it after the runtime stops.
func (ca *CA) openMTCSQLRuntime(ctx context.Context, database acme.DB,
	options mtcOptions, sqlStore *authoritydb.DB,
	expectedViewDomainID [32]byte, expectedRoleWire []byte,
) (opened *mtcruntime.Runtime, viewStore *authoritydb.DB, err error) {
	if ca == nil || ca.auth == nil || ca.config == nil ||
		ca.config.MTC == nil || ca.config.MTC.ViewStore == nil ||
		ctx == nil || ctx.Err() != nil || sqlStore == nil ||
		options.Runtime.JournalPath != "" ||
		options.Runtime.ViewPath != "" ||
		options.Runtime.MaxEntries == 0 ||
		options.MaxPayloadBytes <= 0 {
		return nil, nil, errMTCServices
	}
	if err := ca.config.MTC.ValidateForDatabase(ca.config.Address,
		ca.config.DB); err != nil {
		return nil, nil, err
	}
	acmeStore, ok := database.(*acmeNoSQL.DB)
	if !ok || !acmeStore.SharesAuthorityStore(ca.auth.GetDatabase()) ||
		!acmeStore.SharesAuthorityStore(sqlStore) {
		return nil, nil, errMTCServices
	}
	guardClient, ok := options.Runtime.Guard.(transport.GuardClient)
	if !ok || guardClient.RPC == nil {
		return nil, nil, errMTCServices
	}
	origin, err := certificate.LogOrigin(options.Runtime.Trust.CAID,
		options.Runtime.Trust.LogNumber)
	if err != nil {
		return nil, nil, err
	}
	if err := sqlStore.EnableSQLMTCContinuity(origin,
		authorityRoleTable, authoritySQLContinuityKey); err != nil {
		return nil, nil, err
	}
	caName, err := certificate.Name(options.Runtime.Trust.CAID)
	if err != nil {
		return nil, nil, err
	}
	signer, err := cosign.NewSigner(caName, options.Runtime.Signer)
	if err != nil {
		return nil, nil, err
	}
	effects, err := sqlStore.NewMTCSQLEffectClaimer(authorityRoleTable)
	if err != nil {
		return nil, nil, err
	}
	journal, err := ledger.OpenNoSQLJournal(sqlStore, origin,
		options.Runtime.MaxEntries,
		options.Runtime.Trust.Limits.MaxCertificateBytes,
		options.Runtime.Trust.Limits.MaxCertificateBytes)
	if err != nil {
		return nil, nil, err
	}
	viewStore, err = authoritydb.OpenForRole(ca.config.MTC.ViewStore)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, viewStore.Shutdown())
			viewStore = nil
		}
	}()
	authorityTarget, err := sqlStore.SQLMigrationTargetIdentity(ctx)
	if err != nil || len(authorityTarget) == 0 ||
		len(authorityTarget) > 4096 {
		return nil, viewStore, errors.New("MTC SQL authority target identity is unavailable")
	}
	viewTarget, err := viewStore.SQLMigrationTargetIdentity(ctx)
	if err != nil || len(viewTarget) == 0 || len(viewTarget) > 4096 ||
		bytes.Equal(viewTarget, authorityTarget) {
		return nil, viewStore, errors.New("MTC SQL view is not an independent target")
	}
	viewDomainID, err := readMTCSQLDomainID(viewStore)
	if err != nil || viewDomainID != expectedViewDomainID {
		return nil, viewStore, errors.New("MTC SQL signing view domain differs from authority role")
	}
	view, err := cosign.OpenNoSQLView(viewStore, origin, signer,
		guardClient)
	if err != nil {
		return nil, viewStore, err
	}
	opened, err = mtcruntime.OpenFencedStores(ctx, options.Runtime,
		mtcruntime.FencedOptions{
			Effects: effects,
			CompletionClaims: func(callCtx context.Context,
				requestID [32]byte,
			) (issuer.CompletionEffectClaimer, error) {
				if callCtx == nil || callCtx.Err() != nil {
					return nil, errors.New("MTC SQL journal is unavailable")
				}
				ref, found, err := journal.ACMEOrderByRequestID(requestID)
				if err != nil || !found {
					return nil, errors.Join(err,
						errors.New("MTC ACME order reference is unavailable"))
				}
				return acmeStore.NewMTCCompletionEffectClaimer(callCtx,
					ref, ca.auth.GetDatabase(), effects)
			},
			CheckpointStoreFactory: func(openJournal mtcruntime.Journal,
				openView mtcruntime.View, guard transport.GuardClient,
				mirror transport.MirrorClient,
			) (worker.FencedCheckpointStore, error) {
				if openJournal != journal || openView != view {
					return nil, errMTCServices
				}
				return newMTCSQLCheckpointStore(sqlStore, ca.config,
					journal, view, guard, mirror, expectedRoleWire)
			},
			MaxPayloadBytes:        options.MaxPayloadBytes,
			MaxLandmarkScanEntries: options.Runtime.MaxEntries,
		}, journal, view)
	if err != nil {
		return nil, viewStore, err
	}
	return opened, viewStore, nil
}
