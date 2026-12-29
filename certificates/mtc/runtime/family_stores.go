// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

// JournalRuntime contains services fixed to one journal. The family owner
// supervises one checkpoint worker per selected journal and one separate
// landmark manager for the whole CA. It must not run concurrent workers built
// from separate wrappers for the same journal. Nothing starts in a constructor.
type JournalRuntime struct {
	Journal Journal
	View    View
	Issuer  *issuer.Issuer
	Worker  *worker.Worker
}

// PrepareLocalFamilyStores selects exactly Options.Trust.LogNumber, never a
// substitute current journal. The caller has checked the authority role and
// physical independence of the borrowed stores. Configuration and identities
// are checked again here, including the historical mirror for a closed log.
// No store, checkpoint or signature is created and no remote call is made.
// The owner must bind key admission and supervise checkpoint verification
// before allowing mutations. Historical reads do not depend on that gate.
// A single landmark.NewFamily manager is owned separately by the supervisor.
func PrepareLocalFamilyStores(ctx context.Context, options Options,
	family *ledger.NoSQLFamily, views *cosign.NoSQLFamilyViews,
	config ledger.NoSQLFamilyConfig,
) (*JournalRuntime, error) {
	return prepareFamilyStores(ctx, options, family, views, config, nil)
}

// PrepareFencedFamilyStores prepares an exact journal using the existing v2
// effect protocol and borrowed nosql owners. It never reconciles on selection;
// the checkpoint supervisor alone performs that work. No family store is made.
func PrepareFencedFamilyStores(ctx context.Context, options Options, family *ledger.NoSQLFamily,
	views *cosign.NoSQLFamilyViews, config ledger.NoSQLFamilyConfig, fenced FencedOptions,
) (*JournalRuntime, error) {
	return prepareFamilyStores(ctx, options, family, views, config, &fenced)
}

func prepareFamilyStores(ctx context.Context, options Options, family *ledger.NoSQLFamily,
	views *cosign.NoSQLFamilyViews, config ledger.NoSQLFamilyConfig, fenced *FencedOptions,
) (*JournalRuntime, error) {
	if ctx == nil || family == nil || views == nil ||
		options.Trust.CAPublic == nil || options.Trust.MirrorPublic == nil ||
		isNilService(options.Signer) || isNilService(options.Guard) || isNilService(options.Mirror) {
		return nil, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !bytes.Equal(config.CAID, options.Trust.CAID) ||
		config.CAPublicHash != sha256.Sum256(options.Trust.CAPublic.Bytes()) ||
		config.Capacity != options.MaxEntries {
		return nil, ErrConfiguration
	}
	identity, _, err := family.Current(ctx)
	if err != nil {
		return nil, err
	}
	expected, err := config.Identity(identity.Domain)
	if err != nil || expected != identity {
		return nil, errors.Join(ErrConfiguration, err)
	}
	firstOrigin, err := certificate.LogOrigin(config.CAID, 1)
	if err != nil {
		return nil, err
	}
	if err := views.CheckBinding(ctx, cosign.FamilyViewConfig{
		FirstOrigin: firstOrigin, FamilyHash: identity.Hash,
		CAPublicHash: config.CAPublicHash, Last: config.Last, Capacity: config.Capacity,
	}); err != nil {
		return nil, err
	}
	number := options.Trust.LogNumber
	journal, err := family.Journal(ctx, number,
		options.Trust.Limits.MaxCertificateBytes, options.Trust.Limits.MaxCertificateBytes)
	if err != nil {
		return nil, err
	}
	name, err := certificate.Name(config.CAID)
	if err != nil {
		return nil, err
	}
	signer, err := cosign.NewSigner(name, options.Signer)
	if err != nil {
		return nil, err
	}
	var view *cosign.NoSQLView
	var identityFenced fencedIdentity
	if fenced == nil {
		view, err = views.View(ctx, number, signer, options.Guard)
		if err == nil {
			err = validateLocalStores(ctx, options, journal, view)
		}
	} else {
		identityFenced, err = validateFencedIdentity(ctx, options, *fenced)
		if err == nil {
			view, err = views.FencedView(ctx, number, signer, identityFenced.guard)
		}
		if err == nil && (!journal.FencedCheckpointsReady() || !bytes.Equal(view.FencedPublicKeyBytes(), options.Trust.CAPublic.Bytes())) {
			err = ErrConfiguration
		}
	}
	if err != nil {
		return nil, err
	}
	_, current, err := family.Current(ctx)
	if err != nil {
		return nil, err
	}
	if number < current {
		closed, err := family.Closed(ctx, number, options.Trust.CAPublic)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(closed.MirrorID, options.Trust.MirrorID) ||
			!bytes.Equal(closed.MirrorPublic, options.Trust.MirrorPublic.Bytes()) {
			return nil, ErrConfiguration
		}
	}
	if fenced != nil {
		return prepareFencedJournalComponents(options, *fenced, journal, view, identityFenced)
	}
	return prepareJournalComponents(options, journal, view)
}

// Close releases the wrappers after all callers have drained. The borrowed
// authority and independent-view handles remain owned by their caller.
func (r *JournalRuntime) Close() error {
	if r == nil {
		return nil
	}
	return errors.Join(r.View.Close(), r.Journal.Close())
}
