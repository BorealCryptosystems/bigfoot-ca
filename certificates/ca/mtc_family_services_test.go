// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/stretchr/testify/require"
)

// Use the actual CA attach/run/stop boundaries with initialized family stores.
// Configuration-file key loading and the executable entrypoint are separate
// integration cases; these settings contain real signers and pinned mTLS clients.
func TestCAMTCFamilyServices(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			cfg := mtcCATestConfig(t, t.TempDir())
			cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
			cfg.MTC.Public, cfg.MTC.LDP = nil, nil
			configureMTCFamilyTestCRL(t, x, cfg)
			a, err := authority.New(cfg, authority.WithDatabase(x.owner), authority.WithMTCRole())
			require.NoError(t, err)
			t.Cleanup(a.CloseForReload)
			store, err := acmeNoSQL.New(x.owner)
			require.NoError(t, err)
			settings := x.selector.base
			settings.MaxOutstanding = 8
			settings.CompletionPageSize = 1
			settings.LandmarkRetry = time.Second
			settings.WorkerInterval = time.Second
			settings.CompletionInterval = time.Second
			settings.LandmarkInterval = time.Second
			public, client := mtcFamilyPublicOptions(t)
			settings.Public = &public
			require.NoError(t, x.viewOwner.Shutdown())
			x.viewOwner = nil // attachMTC now owns the independently opened view.
			ca := &CA{
				config: cfg,
				auth:   a,
				opts:   &options{database: x.owner},
			}
			issuer, err := ca.attachMTC(t.Context(), store, settings)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ca.mtc.stop()) })
			require.NotNil(t, ca.mtc.familyLoops)
			require.Nil(t, ca.mtc.runtime, "family must not silently run the first journal as mono")
			require.False(t, ca.mtc.gate.active.Load())
			require.ErrorIs(t, issuer.BindMTCOrder(t.Context(), "order", "account", [32]byte{}, [32]byte{}), errMTCUnavailable)
			x.selector = ca.mtc.family
			acmeFixture := serveMTCFamilyACMEFixture(t, x, store, a, ca.mtc.gate)
			peer := startAttachedMTCFamilyPublic(t, ca)
			finished := make(chan error, 1)
			go func() { finished <- ca.mtc.run(t.Context()) }()
			waitMTCFamilyService(t, finished, func() bool { return ca.mtc.gate.active.Load() })
			var first *acme.Order
			var firstDER []byte
			for number := uint16(1); number <= 3; number++ {
				order := acmeFixture.readyOrder(t)
				wire, err := acmeFixture.client.FetchMTCOrderContext(t.Context(), acmeFixture.baseURL+"/order/"+order.ID, 65536)
				require.NoError(t, err)
				require.NoError(t, acmeFixture.client.FinalizeMTCOrderContext(t.Context(), wire.FinalizeURL, acmeFixture.csr))
				// Observe storage only: no polling endpoint may complete the order
				// on behalf of the background service being exercised.
				waitMTCFamilyService(t, finished, func() bool {
					fresh, err := store.GetOrder(t.Context(), order.ID)
					require.NoError(t, err)
					if fresh.Status == acme.StatusValid {
						order = fresh
						return true
					}
					return false
				})
				cert, err := store.GetCertificate(t.Context(), order.CertificateID)
				require.NoError(t, err)
				trust := settings.Runtime.Trust
				trust.LogNumber = number
				trust.Now, trust.Purpose = time.Now(), x509.ExtKeyUsageAny
				leaf, err := certificate.VerifyStandalone(cert.Leaf.Raw, trust)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48, leaf.SerialNumber.Uint64())
				if number == 1 {
					first, firstDER = order, leaf.Raw
				}
				selected, _, err := ca.mtc.family.forOrigin(t.Context(), order.MTC.Origin)
				require.NoError(t, err)
				waitMTCFamilyService(t, finished, func() bool {
					latest, _, err := selected.Journal.ActiveLandmarks(time.Now(), 8)
					require.NoError(t, err)
					return latest > 0
				})
				require.NoError(t, selected.Close())
				waitMTCFamilyService(t, finished, func() bool {
					status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, fmt.Sprintf("%s/proofs/%d/checkpoint", peer.URL, number))
					require.NoError(t, err)
					return status == http.StatusOK
				})
			}
			require.Nil(t, ca.MTCServiceError(), "last configured capacity must not stop the CA services")
			status, original, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			status, crl, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/crl")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			list, err := x509.ParseRevocationList(crl)
			require.NoError(t, err)
			crlIssuer, err := x509.ParseCertificate(settings.CACertificateDER)
			require.NoError(t, err)
			require.NoError(t, list.CheckSignatureFrom(crlIssuer))
			x.stopMirror()
			x.stopGuard()
			waitMTCFamilyService(t, finished, func() bool { return ca.MTCServiceError() != nil })
			require.False(t, ca.mtc.gate.active.Load())
			status, historical, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, original, historical)
			bundle, err := acmeFixture.client.FetchMTCBundleContext(t.Context(), acmeFixture.baseURL+"/certificate/"+first.CertificateID, 65536)
			require.NoError(t, err)
			require.Equal(t, firstDER, mtcFamilyBundleLeaf(t, bundle))
			require.NoError(t, ca.mtc.stop())
			require.NoError(t, <-finished)
			require.False(t, ca.mtc.gate.maintenance.Load())
			peer.Close()
			view, err := authoritydb.OpenForRole(cfg.MTC.ViewStore)
			require.NoError(t, err, "stop must release the independent view lock")
			require.NoError(t, view.Shutdown())
			// A new CA construction creates a fresh ACME adapter. A bound adapter
			// must not be rebound to another selector, even on the same owner.
			store, err = acmeNoSQL.New(x.owner)
			require.NoError(t, err)
			_, err = ca.attachMTC(t.Context(), store, settings)
			require.NoError(t, err)
			require.False(t, ca.mtc.checkpointVerified)
			peer = startAttachedMTCFamilyPublic(t, ca)
			go func() { finished <- ca.mtc.run(t.Context()) }()
			waitMTCFamilyService(t, finished, func() bool { return ca.MTCServiceError() != nil })
			require.False(t, ca.mtc.gate.active.Load())
			status, historical, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, original, historical)
			require.NoError(t, ca.mtc.stop())
			require.NoError(t, <-finished)
		})
	}
}

func startAttachedMTCFamilyPublic(t *testing.T, ca *CA) *httptest.Server {
	t.Helper()
	listener := ca.mtcPublicSrv
	peer := httptest.NewUnstartedServer(listener.Handler)
	peer.Config, peer.TLS = listener.Server, listener.TLSConfig.Clone()
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer
}

func waitMTCFamilyService(t *testing.T, finished <-chan error, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(300 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if ready() {
			return
		}
		select {
		case err := <-finished:
			t.Fatalf("CA supervision stopped unexpectedly: %v", err)
		case <-deadline.C:
			t.Fatal("CA supervision deadline expired")
		case <-tick.C:
		}
	}
}

func TestCAMTCFamilyAttachmentRefusals(t *testing.T) {
	ca := &CA{}
	_, err := ca.attachMTCFamily(context.Background(), nil, mtcOptions{}, nil)
	require.Error(t, err)
	_, err = ca.attachMTCFamily(context.Background(), nil, mtcOptions{Lifecycle: &mtcLifecycleOptions{}}, new(authoritydb.DB))
	require.ErrorContains(t, err, "lifecycle validation is not available")
}
