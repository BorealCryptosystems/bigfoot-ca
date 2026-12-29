// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
)

// openMTCLocalRuntime uses the authority's selected embedded nosql driver
// for the ACME state and journal, and an independent store of that driver
// for the signing view. Opening never creates a missing MTC role or genesis.
func (ca *CA) openMTCLocalRuntime(ctx context.Context,
	database acme.DB, options mtcOptions, authority *authoritydb.DB,
) (opened *mtcruntime.Runtime, viewStore *authoritydb.DB, err error) {
	if ca == nil || ca.auth == nil || ca.config == nil ||
		ca.config.MTC == nil || ca.config.MTC.ViewStore == nil ||
		ctx == nil || ctx.Err() != nil || authority == nil ||
		options.Runtime.JournalPath != "" ||
		options.Runtime.ViewPath != "" ||
		options.Runtime.MaxEntries == 0 ||
		ca.config.MTC.ValidateForDatabase(ca.config.Address,
			ca.config.DB) != nil {
		return nil, nil, errMTCServices
	}
	acmeStore, ok := database.(*acmeNoSQL.DB)
	if !ok || !acmeStore.SharesAuthorityStore(ca.auth.GetDatabase()) ||
		!acmeStore.SharesAuthorityStore(authority) {
		return nil, nil, errMTCServices
	}
	origin, err := certificate.LogOrigin(options.Runtime.Trust.CAID,
		options.Runtime.Trust.LogNumber)
	if err != nil {
		return nil, nil, err
	}
	journal, err := ledger.OpenLocalNoSQLJournal(authority, origin,
		options.Runtime.MaxEntries,
		options.Runtime.Trust.Limits.MaxCertificateBytes,
		options.Runtime.Trust.Limits.MaxCertificateBytes)
	if err != nil {
		return nil, nil, err
	}
	viewConfig := ca.config.MTC.ViewStore
	for _, path := range []string{viewConfig.DataSource, viewConfig.ValueDir} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); err != nil {
			return nil, nil, errors.New("MTC local signing view is unavailable")
		}
	}
	viewStore, err = authoritydb.OpenForRole(viewConfig)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, viewStore.Shutdown())
			viewStore = nil
		}
	}()
	inspector, ok := viewStore.DB.(interface {
		HasOnlyTable([]byte) (bool, error)
	})
	if !ok {
		return nil, viewStore, errMTCServices
	}
	onlyView, err := inspector.HasOnlyTable(cosign.NoSQLViewTable())
	if err != nil || !onlyView {
		return nil, viewStore, errors.Join(err, errMTCServices)
	}
	caName, err := certificate.Name(options.Runtime.Trust.CAID)
	if err != nil {
		return nil, viewStore, err
	}
	signer, err := cosign.NewSigner(caName, options.Runtime.Signer)
	if err != nil {
		return nil, viewStore, err
	}
	view, err := cosign.OpenLocalNoSQLView(viewStore, origin, signer,
		options.Runtime.Guard)
	if err != nil {
		return nil, viewStore, err
	}
	opened, err = mtcruntime.PrepareLocalStores(ctx, options.Runtime,
		journal, view)
	if err != nil {
		return nil, viewStore, err
	}
	return opened, viewStore, nil
}
