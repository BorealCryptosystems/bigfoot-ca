// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
)

// Bind the selected runtime to the existing family, then retain its first
// journal as the participant's immutable origin. Rotation does not alter it.
func bindMTCFamilyParticipant(store *db.DB, cfg *config.MTCConfig, opened *mtcruntime.Runtime,
	role authorityRoleRecord, number uint16,
) (*ledger.NoSQLFamily, ledger.NoSQLFamilyIdentity, mtcJournalIdentity, error) {
	invalid := func(err error) (*ledger.NoSQLFamily, ledger.NoSQLFamilyIdentity, mtcJournalIdentity, error) {
		return nil, ledger.NoSQLFamilyIdentity{}, nil, err
	}
	if role.LogNumber != 1 || role.LastLogNumber <= 1 {
		return invalid(errMTCServices)
	}
	origin, err := certificate.LogOrigin(role.CAID, 1)
	if err != nil || role.Origin != origin {
		return invalid(errMTCServices)
	}
	ctx := context.Background()
	family, err := openConfiguredMTCFamily(ctx, store, cfg)
	if err != nil {
		return invalid(err)
	}
	identity, current, err := family.Current(ctx)
	if err != nil || number == 0 || number > current {
		return invalid(errors.Join(errMTCServices, err))
	}
	journal, ok := opened.Journal.(*ledger.NoSQLJournal)
	if !ok {
		return invalid(errMTCServices)
	}
	binding, err := journal.FamilyBinding(ctx, store)
	if err != nil || binding != identity {
		return invalid(errors.Join(errMTCServices, err))
	}
	expected, err := certificate.LogOrigin(role.CAID, number)
	observed, identityErr := journal.Identity()
	if err != nil || identityErr != nil || observed.Origin != expected {
		return invalid(errors.Join(errMTCServices, err, identityErr))
	}
	limit := certificate.DefaultLimits().MaxCertificateBytes
	first, err := family.Journal(ctx, 1, limit, limit)
	if err != nil {
		return invalid(err)
	}
	return family, identity, first, nil
}
