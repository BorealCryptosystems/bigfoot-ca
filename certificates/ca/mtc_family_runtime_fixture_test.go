// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

type mtcFamilyRuntimeFixture struct {
	mirrorConfiguration mtcLabConfig
	cfg                 *config.Config
	owner               *authoritydb.DB
	viewOwner           *authoritydb.DB
	views               *cosign.NoSQLFamilyViews
	selector            *mtcFamilyRuntime
	options             mtcOptions
	guardCalls          *atomic.Uint64
	mirrorCalls         *atomic.Uint64
	stopGuard           func()
	stopMirror          func()
}

// Count calls without replacing any service behavior. Both listeners serve
// the real configured mTLS family endpoints and their actual stores/signers.
func startMTCFamilyPeer(t *testing.T, cfg mtcLabConfig) (string, *atomic.Uint64, func()) {
	t.Helper()
	service, err := openMTCLabService(cfg, []byte("password"))
	require.NoError(t, err)
	calls := new(atomic.Uint64)
	handler := service.server.Handler
	service.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler.ServeHTTP(w, r)
	})
	finished := make(chan error, 1)
	go func() {
		finished <- service.server.Serve(tls.NewListener(service.listener, service.server.TLSConfig))
	}()
	var publicDone chan error
	if service.publicServer != nil {
		publicDone = make(chan error, 1)
		go func() {
			publicDone <- service.publicServer.Serve(tls.NewListener(service.publicListener, service.publicServer.TLSConfig))
		}()
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			require.NoError(t, service.server.Close())
			require.True(t, errors.Is(<-finished, http.ErrServerClosed))
			if publicDone != nil {
				require.NoError(t, service.publicServer.Close())
				require.ErrorIs(t, <-publicDone, http.ErrServerClosed)
			}
			require.NoError(t, service.closeStore())
		})
	}
	t.Cleanup(stop)
	return "https://" + service.listener.Addr().String(), calls, stop
}

func newMTCFamilyRuntimeFixture(t *testing.T, driver string) *mtcFamilyRuntimeFixture {
	t.Helper()
	return newMTCFamilyRuntimeFixtureCapacity(t, driver, 1)
}

func newMTCFamilyRuntimeFixtureCapacity(t *testing.T, driver string, capacity uint64) *mtcFamilyRuntimeFixture {
	t.Helper()
	return newMTCFamilyRuntimeRange(t, driver, capacity, 3)
}

func newMTCFamilyRuntimeRange(t *testing.T, driver string, capacity uint64, last uint16) *mtcFamilyRuntimeFixture {
	t.Helper()
	require.Greater(t, capacity, uint64(0))
	require.LessOrEqual(t, capacity, uint64(8))
	lab, roots, guardIdentity, mirrorIdentity := mtcLabFixture(t)
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	lab.CAPublic = caKey.Public().(*mldsa.PublicKey).Bytes()
	lab.LastLogNumber = last
	lab.MaxEntries = capacity
	lab.MaxBatch = 1
	// Test supervision limits do not impose a production latency contract.
	lab.ReadHeaderTime, lab.ReadTime, lab.WriteTime = "300s", "300s", "300s"
	guardURL, guardCalls, stopGuard := startMTCFamilyPeer(t, lab)
	lab.Role = "mirror"
	mirrorURL, mirrorCalls, stopMirror := startMTCFamilyPeer(t, lab)
	clients := make([]*transport.Client, 2)
	for i, identity := range []tls.Certificate{guardIdentity, mirrorIdentity} {
		clients[i], err = transport.NewClient([]string{guardURL, mirrorURL}[i], &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{identity},
		}, transport.ClientOptions{
			Timeout:          300 * time.Second,
			MaxRequestBytes:  256 << 10,
			MaxResponseBytes: 256 << 10,
		})
		require.NoError(t, err)
	}
	cfg := mtcFamilyInitConfig(t, driver)
	cfg.MTC.LastLogNumber = last
	cfg.MTC.CAID = lab.CAID
	cfg.MTC.MirrorID = lab.MirrorID
	cfg.MTC.CAPublic = lab.CAPublic
	cfg.MTC.MirrorPublic = lab.MirrorPublic
	cfg.MTC.MaxEntries = capacity
	cfg.MTC.MaxBatch = 1
	owner, err := authoritydb.OpenForRole(cfg.DB)
	require.NoError(t, err)
	x := &mtcFamilyRuntimeFixture{
		cfg:                 cfg,
		mirrorConfiguration: lab,
		owner:               owner,
		guardCalls:          guardCalls,
		mirrorCalls:         mirrorCalls,
		stopGuard:           stopGuard,
		stopMirror:          stopMirror,
	}
	t.Cleanup(func() {
		if x.viewOwner != nil {
			require.NoError(t, x.viewOwner.Shutdown())
		}
		require.NoError(t, x.owner.Shutdown())
	})
	require.NoError(t, ensureAuthorityRole(owner, cfg, &options{initializeLocalStore: true}))
	// Exercise URI derivation by the selector. No public listener is needed
	// to issue a certificate containing this configured endpoint.
	cfg.MTC.LDP = &config.MTCLDPConfig{
		ExperimentalOID:   "1.3.6.1.4.1.68084.1.2.2.1.1",
		MaxExtensionBytes: 512,
	}
	cfg.MTC.Public = &config.MTCPublicDistributionConfig{PrefixURL: "https://ldp.example.test"}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), lab.MirrorPublic)
	require.NoError(t, err)
	x.options = mtcOptions{
		ProvisionerID: cfg.MTC.ProvisionerID,
		Runtime: mtcruntime.Options{
			Trust: certificate.Trust{
				Mode:         certificate.TrustDirectKey,
				CAID:         lab.CAID,
				MirrorID:     lab.MirrorID,
				LogNumber:    1,
				CAPublic:     caKey.Public().(*mldsa.PublicKey),
				MirrorPublic: public,
				Revocation:   certificate.RevocationByPolicyNotRequired,
				Limits:       certificate.DefaultLimits(),
			},
			Signer:          caKey,
			Guard:           transport.GuardClient{RPC: clients[0]},
			Mirror:          transport.MirrorClient{RPC: clients[1]},
			MaxEntries:      capacity,
			MaxBatch:        1,
			LandmarkCadence: time.Second,
			MaxLifetime:     time.Hour,
		},
	}
	x.openSelector(t)
	return x
}

func (x *mtcFamilyRuntimeFixture) openSelector(t *testing.T) {
	t.Helper()
	var err error
	x.viewOwner, err = authoritydb.OpenForRole(x.cfg.MTC.ViewStore)
	require.NoError(t, err)
	family, err := openConfiguredMTCFamily(t.Context(), x.owner, x.cfg.MTC)
	require.NoError(t, err)
	identity, _, err := family.Current(t.Context())
	require.NoError(t, err)
	viewConfig, err := configuredMTCFamilyView(x.cfg.MTC, identity)
	require.NoError(t, err)
	x.views, err = cosign.OpenLocalFamilyViews(t.Context(), x.viewOwner, viewConfig)
	require.NoError(t, err)
	x.selector, err = prepareMTCFamilyRuntime(t.Context(), x.owner, x.views, x.cfg, x.options)
	require.NoError(t, err)
}

func (x *mtcFamilyRuntimeFixture) reopen(t *testing.T) {
	t.Helper()
	require.NoError(t, x.viewOwner.Shutdown())
	x.viewOwner = nil
	require.NoError(t, x.owner.Shutdown())
	var err error
	x.owner, err = authoritydb.OpenForRole(x.cfg.DB)
	require.NoError(t, err)
	x.openSelector(t)
}
