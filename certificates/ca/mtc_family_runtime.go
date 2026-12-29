// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// mtcFamilyRuntime borrows already opened, independently checked stores and
// pinned clients. It holds no per-journal cache, connection or worker loop.
// The supervisor owns selected components. All issuers share one local key
// admission binding, installed before exposing them for mutation.
type mtcFamilyRuntime struct {
	effectsMu    sync.Mutex
	publicFenced func(context.Context, *transport.PublicDistribution, bool) (bool, error)
	owner        *authoritydb.DB
	family       *ledger.NoSQLFamily
	views        *cosign.NoSQLFamilyViews
	config       ledger.NoSQLFamilyConfig
	base         mtcOptions
	participant  *mtcRegistryParticipant
	ldp          *config.MTCLDPConfig
	ldpPrefix    string
	admission    mtcFamilyAdmission
	lifecycle    mtcLifecycleValidator
	fenced       func(context.Context, mtcOptions) (mtcruntime.FencedOptions, error)
}

func prepareMTCFamilyRuntime(ctx context.Context, owner *authoritydb.DB,
	views *cosign.NoSQLFamilyViews, cfg *config.Config, options mtcOptions,
) (*mtcFamilyRuntime, error) {
	if ctx == nil || owner == nil || views == nil || cfg == nil || cfg.MTC == nil ||
		options.Runtime.Trust.LogNumber != 1 {
		return nil, errMTCServices
	}
	family, err := openConfiguredMTCFamily(ctx, owner, cfg.MTC)
	if err != nil {
		return nil, err
	}
	return prepareMTCFamilyCatalog(ctx, owner, views, cfg, options, family)
}

func prepareMTCFamilyCatalog(ctx context.Context, owner *authoritydb.DB, views *cosign.NoSQLFamilyViews,
	cfg *config.Config, options mtcOptions, family *ledger.NoSQLFamily,
) (*mtcFamilyRuntime, error) {
	if family == nil || family.CheckOwner(ctx, owner) != nil {
		return nil, errMTCServices
	}
	configuration, err := configuredMTCFamily(cfg.MTC)
	if err != nil {
		return nil, err
	}
	if options.ProvisionerID == "" || options.ProvisionerID != cfg.MTC.ProvisionerID ||
		options.Runtime.MaxEntries != configuration.Capacity {
		return nil, errMTCServices
	}
	identity, _, err := family.Current(ctx)
	if err != nil {
		return nil, err
	}
	viewConfig, err := configuredMTCFamilyView(cfg.MTC, identity)
	if err != nil {
		return nil, err
	}
	if err := views.CheckBinding(ctx, viewConfig); err != nil {
		return nil, err
	}
	first, err := family.Journal(ctx, 1, options.Runtime.Trust.Limits.MaxCertificateBytes,
		options.Runtime.Trust.Limits.MaxCertificateBytes)
	if err != nil {
		return nil, err
	}
	participant, err := newMTCStoreParticipant(owner, cfg,
		&mtcruntime.Runtime{Journal: first}, options)
	if err != nil {
		return nil, err
	}
	guardClient, guardOK := options.Runtime.Guard.(transport.GuardClient)
	mirrorClient, mirrorOK := options.Runtime.Mirror.(transport.MirrorClient)
	if !guardOK || !mirrorOK || guardClient.RPC == nil || mirrorClient.RPC == nil {
		return nil, errors.New("MTC family requires its configured guard and mirror clients")
	}
	configuration.CAID = bytes.Clone(configuration.CAID)
	options.Runtime.Trust.CAID = bytes.Clone(options.Runtime.Trust.CAID)
	options.Runtime.Trust.MirrorID = bytes.Clone(options.Runtime.Trust.MirrorID)
	selected := &mtcFamilyRuntime{
		owner:       owner,
		family:      family,
		views:       views,
		config:      configuration,
		base:        options,
		participant: participant,
	}
	if cfg.MTC.LDP != nil {
		if _, err := cfg.MTC.LDPBaseURIForLog(1); err != nil {
			return nil, err
		}
		ldp := *cfg.MTC.LDP
		selected.ldp = &ldp
		selected.ldpPrefix = cfg.MTC.Public.PrefixURL
	}
	return selected, nil
}

// current is only for a new operation. After reservation, the caller must use
// the persisted origin with forOrigin, including after an uncertain response.
func (f *mtcFamilyRuntime) current(ctx context.Context) (*mtcruntime.JournalRuntime, mtcOptions, error) {
	if f == nil {
		return nil, mtcOptions{}, errMTCServices
	}
	_, number, err := f.family.Current(ctx)
	if err != nil {
		return nil, mtcOptions{}, err
	}
	return f.forNumber(ctx, number)
}

func (f *mtcFamilyRuntime) forOrigin(ctx context.Context, origin string) (*mtcruntime.JournalRuntime, mtcOptions, error) {
	if f == nil {
		return nil, mtcOptions{}, errMTCServices
	}
	number, err := f.family.ResolveOrigin(ctx, origin)
	if err != nil {
		return nil, mtcOptions{}, err
	}
	return f.forNumber(ctx, number)
}

func (f *mtcFamilyRuntime) forNumber(ctx context.Context, number uint16) (*mtcruntime.JournalRuntime, mtcOptions, error) {
	if f == nil || ctx == nil {
		return nil, mtcOptions{}, errMTCServices
	}
	if err := ctx.Err(); err != nil {
		return nil, mtcOptions{}, err
	}
	if err := f.family.CheckOwner(ctx, f.owner); err != nil {
		return nil, mtcOptions{}, err
	}
	if _, err := f.participant.MTCIdentity(); err != nil {
		return nil, mtcOptions{}, err
	}
	_, current, err := f.family.Current(ctx)
	if err != nil || number == 0 || number > current {
		return nil, mtcOptions{}, errors.Join(errMTCServices, err)
	}
	options := f.base
	options.Runtime.Trust.LogNumber = number
	options.Runtime.Trust.CAID = bytes.Clone(f.base.Runtime.Trust.CAID)
	options.Runtime.Trust.MirrorID = bytes.Clone(f.base.Runtime.Trust.MirrorID)
	if number < current {
		closed, err := f.family.Closed(ctx, number, options.Runtime.Trust.CAPublic)
		if err != nil {
			return nil, mtcOptions{}, err
		}
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), closed.MirrorPublic)
		if err != nil {
			return nil, mtcOptions{}, err
		}
		options.Runtime.Trust.MirrorID = bytes.Clone(closed.MirrorID)
		options.Runtime.Trust.MirrorPublic = public
	}
	origin, err := certificate.LogOrigin(f.config.CAID, number)
	if err != nil {
		return nil, mtcOptions{}, err
	}
	guardClient := f.base.Runtime.Guard.(transport.GuardClient)
	guardClient.LogNumber = number
	mirrorClient := f.base.Runtime.Mirror.(transport.MirrorClient)
	mirrorClient.LogNumber = number
	mirrorClient.Origin = origin
	mirrorClient.PublicKey = options.Runtime.Trust.MirrorPublic
	options.Runtime.Guard = guardClient
	options.Runtime.Mirror = mirrorClient
	options.Runtime.LDP = nil
	if f.ldp != nil {
		options.Runtime.LDP = &mtcruntime.LDPIssuanceOptions{
			ExperimentalOID:   f.ldp.ExperimentalOID,
			BaseURI:           f.ldpPrefix + "/" + strconv.FormatUint(uint64(number), 10) + "/ldp",
			MaxExtensionBytes: f.ldp.MaxExtensionBytes,
		}
	}
	var opened *mtcruntime.JournalRuntime
	if f.fenced == nil {
		opened, err = mtcruntime.PrepareLocalFamilyStores(ctx, options.Runtime, f.family, f.views, f.config)
	} else {
		var fenced mtcruntime.FencedOptions
		fenced, err = f.fenced(ctx, options)
		if err == nil {
			opened, err = mtcruntime.PrepareFencedFamilyStores(ctx, options.Runtime, f.family, f.views, f.config, fenced)
		}
	}
	if err != nil {
		return nil, mtcOptions{}, fmt.Errorf("prepare MTC journal %d: %w", number, err)
	}
	if err := opened.Issuer.BindLocalKeyAdmission(f.admission.appendEntry, f.admission.complete); err != nil {
		return nil, mtcOptions{}, errors.Join(err, opened.Close())
	}
	return opened, options, nil
}
