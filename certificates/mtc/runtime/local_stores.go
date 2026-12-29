// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// OpenLocalStores binds preinitialized stores selected by the authority's
// embedded nosql driver. The caller retains the database handles; Runtime
// owns only the journal and view wrappers. No store is created here.
func OpenLocalStores(ctx context.Context, options Options,
	journal *ledger.NoSQLJournal, view *cosign.NoSQLView,
) (*Runtime, error) {
	return localStores(ctx, options, journal, view, true)
}

// PrepareLocalStores validates local identities, keys and stores and builds
// their services without contacting the guard or mirror. It grants no append
// or completion permission. The owner must keep its issuance gate closed until
// Worker.Step succeeds, and supervise Worker for the lifetime of that gate.
// Historical reads can remain available when that checkpoint check fails.
// The caller retains both nosql handles and must drain services before Close.
func PrepareLocalStores(ctx context.Context, options Options,
	journal *ledger.NoSQLJournal, view *cosign.NoSQLView,
) (*Runtime, error) {
	return localStores(ctx, options, journal, view, false)
}

func localStores(ctx context.Context, options Options,
	journal *ledger.NoSQLJournal, view *cosign.NoSQLView, admitCheckpoint bool,
) (*Runtime, error) {
	if err := validateLocalStores(ctx, options, journal, view); err != nil {
		return nil, err
	}
	if admitCheckpoint {
		return openLocalComponents(ctx, options, journal, view)
	}
	return prepareLocalComponents(options, journal, view)
}

func validateLocalStores(ctx context.Context, options Options,
	journal *ledger.NoSQLJournal, view *cosign.NoSQLView,
) error {
	if ctx == nil {
		return ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if isNilService(options.Signer) ||
		isNilService(options.Guard) || isNilService(options.Mirror) ||
		isNilService(journal) || isNilService(view) ||
		options.JournalPath != "" || options.ViewPath != "" ||
		options.MaxEntries == 0 || options.MaxBatch <= 0 ||
		uint64(options.MaxBatch) > options.MaxEntries ||
		options.LandmarkCadence < time.Second ||
		options.MaxLifetime < time.Second ||
		options.Trust.CAPublic == nil ||
		options.Trust.MirrorPublic == nil ||
		!journal.LocalModeReady() || !view.LocalModeReady() ||
		!bytes.Equal(view.FencedPublicKeyBytes(),
			options.Trust.CAPublic.Bytes()) {
		return ErrConfiguration
	}
	caName, err := certificate.Name(options.Trust.CAID)
	if err != nil {
		return err
	}
	signer, err := cosign.NewSigner(caName, options.Signer)
	if err != nil || !bytes.Equal(signer.Public().Bytes(),
		options.Trust.CAPublic.Bytes()) {
		return ErrConfiguration
	}
	origin, err := certificate.LogOrigin(options.Trust.CAID,
		options.Trust.LogNumber)
	if err != nil {
		return err
	}
	state, err := journal.State()
	if err != nil || state.Origin != origin {
		return errors.Join(err, ErrConfiguration)
	}
	viewState, _, err := view.State()
	if err != nil || viewState.Origin != origin {
		return errors.Join(err, ErrConfiguration)
	}
	return ctx.Err()
}
