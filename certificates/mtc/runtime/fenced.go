// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

// FencedOptions supplies the active SQL owner lease, causal checkpoint
// persistence and explicit resource bounds. An operator must not infer these
// values from the journal when configuring a SQL MTC authority.
type FencedOptions struct {
	// OwnerMutex is shared by every borrowed journal of one family; nil keeps a single worker local.
	OwnerMutex             *sync.Mutex
	Effects                effect.Claimer
	CompletionClaims       func(context.Context, [32]byte) (issuer.CompletionEffectClaimer, error)
	CheckpointStoreFactory func(Journal, View,
		transport.GuardClient, transport.MirrorClient) (
		worker.FencedCheckpointStore, error)
	MaxPayloadBytes        int
	MaxLandmarkScanEntries uint64
}

type fencedIdentity struct {
	guard      transport.GuardClient
	mirror     transport.MirrorClient
	caName     string
	mirrorName string
	origin     string
}

func validateFencedIdentity(ctx context.Context, options Options,
	fenced FencedOptions,
) (fencedIdentity, error) {
	if ctx == nil || ctx.Err() != nil || isNilService(options.Signer) ||
		isNilService(options.Guard) || isNilService(options.Mirror) ||
		options.MaxEntries == 0 || options.MaxBatch <= 0 ||
		uint64(options.MaxBatch) > options.MaxEntries ||
		options.LandmarkCadence < time.Second ||
		options.MaxLifetime < time.Second ||
		options.Trust.CAPublic == nil ||
		options.Trust.MirrorPublic == nil ||
		isNilService(fenced.Effects) ||
		fenced.CompletionClaims == nil ||
		fenced.CheckpointStoreFactory == nil ||
		fenced.MaxPayloadBytes <= 0 ||
		fenced.MaxLandmarkScanEntries == 0 ||
		fenced.MaxLandmarkScanEntries > options.MaxEntries ||
		fenced.Effects.Generation() == 0 {
		return fencedIdentity{}, ErrConfiguration
	}
	guardClient, guardOK := options.Guard.(transport.GuardClient)
	mirrorClient, mirrorOK := options.Mirror.(transport.MirrorClient)
	if !guardOK || !mirrorOK || guardClient.RPC == nil ||
		mirrorClient.RPC == nil || mirrorClient.PublicKey == nil ||
		!bytes.Equal(mirrorClient.PublicKey.Bytes(),
			options.Trust.MirrorPublic.Bytes()) {
		return fencedIdentity{}, ErrConfiguration
	}
	caName, err := certificate.Name(options.Trust.CAID)
	if err != nil {
		return fencedIdentity{}, ErrConfiguration
	}
	mirrorName, err := certificate.Name(options.Trust.MirrorID)
	if err != nil || caName == mirrorName {
		return fencedIdentity{}, ErrConfiguration
	}
	signer, err := cosign.NewSigner(caName, options.Signer)
	if err != nil || !bytes.Equal(signer.Public().Bytes(),
		options.Trust.CAPublic.Bytes()) {
		return fencedIdentity{}, ErrConfiguration
	}
	origin, err := certificate.LogOrigin(options.Trust.CAID,
		options.Trust.LogNumber)
	if err != nil || mirrorClient.Origin != origin {
		return fencedIdentity{}, ErrConfiguration
	}
	return fencedIdentity{
		guard: guardClient, mirror: mirrorClient,
		caName: caName, mirrorName: mirrorName, origin: origin,
	}, nil
}

// OpenFencedStores binds preinitialized stores selected by the CA driver.
// On failure the caller retains ownership; on success Runtime owns Close.
// This path refuses file paths, so SQL cannot silently create bbolt state.
func OpenFencedStores(ctx context.Context, options Options,
	fenced FencedOptions, journal Journal, view View,
) (*Runtime, error) {
	identity, err := validateFencedIdentity(ctx, options, fenced)
	if err != nil || options.JournalPath != "" || options.ViewPath != "" ||
		isNilService(journal) || isNilService(view) ||
		!journal.FencedCheckpointsReady() ||
		!bytes.Equal(view.FencedPublicKeyBytes(),
			options.Trust.CAPublic.Bytes()) {
		return nil, ErrConfiguration
	}
	state, err := journal.State()
	if err != nil || state.Origin != identity.origin {
		return nil, errors.Join(err, ErrConfiguration)
	}
	viewState, _, err := view.State()
	if err != nil || viewState.Origin != identity.origin {
		return nil, errors.Join(err, ErrConfiguration)
	}
	return openFencedComponents(ctx, options, fenced, journal, view,
		identity)
}

func openFencedComponents(ctx context.Context, options Options,
	fenced FencedOptions, journal Journal, view View,
	identity fencedIdentity,
) (*Runtime, error) {
	selected, err := prepareFencedJournalComponents(options, fenced, journal, view, identity)
	if err != nil {
		return nil, err
	}

	manager, err := landmark.NewFenced(journal, fenced.Effects,
		options.LandmarkCadence, options.MaxLifetime,
		fenced.MaxLandmarkScanEntries)
	if err != nil {
		return nil, err
	}
	if _, err := selected.Worker.ReconcileFenced(ctx); err != nil {
		return nil, err
	}
	return &Runtime{
		Journal: journal, View: view, Issuer: selected.Issuer,
		Worker: selected.Worker, Landmark: manager,
	}, nil
}

// Prepare only borrowed components; the existing supervisor owns reconciliation.
// Historical selection must not make a remote call or repeat a PKI effect.
func prepareFencedJournalComponents(options Options, fenced FencedOptions, journal Journal, view View, identity fencedIdentity) (*JournalRuntime, error) {
	checkpoints, err := fenced.CheckpointStoreFactory(journal, view,
		identity.guard, identity.mirror)
	if err != nil || isNilService(checkpoints) {
		return nil, errors.Join(err, ErrConfiguration)
	}
	var engine *issuer.Issuer
	if options.LDP == nil {
		engine, err = issuer.NewFenced(journal, view, identity.mirror,
			options.Trust, fenced.Effects, fenced.CompletionClaims)
	} else {
		engine, err = issuer.NewFencedWithLDP(journal, view,
			identity.mirror, options.Trust, fenced.Effects,
			fenced.CompletionClaims, options.LDP.ExperimentalOID,
			options.LDP.BaseURI, options.LDP.MaxExtensionBytes)
	}
	if err != nil {
		return nil, err
	}
	coordinator, err := worker.NewFenced(journal, view, identity.guard,
		identity.mirror, options.Trust.CAPublic,
		options.Trust.MirrorPublic, fenced.Effects,
		checkpoints, identity.caName, identity.mirrorName, options.MaxBatch,
		fenced.MaxPayloadBytes, fenced.OwnerMutex)
	if err != nil {
		return nil, err
	}
	engine, err = engine.WithFencedWorker(coordinator)
	if err != nil {
		return nil, err
	}
	return &JournalRuntime{Journal: journal, View: view, Issuer: engine, Worker: coordinator}, nil
}
