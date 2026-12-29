// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyACMERoutes(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyACMEFixture(t, driver)
			ctx := t.Context()
			var orders []*acme.Order
			var leaves []*x509.Certificate
			for number := uint16(1); number <= 3; number++ {
				order := x.readyOrder(t)
				if number < 3 {
					wire, err := x.client.FetchMTCOrderContext(ctx, x.baseURL+"/order/"+order.ID, 65536)
					require.NoError(t, err)
					require.NoError(t, x.client.FinalizeMTCOrderContext(ctx, wire.FinalizeURL, x.csr))
				} else {
					provider, err := x.auth.LoadProvisionerByID(order.ProvisionerID)
					require.NoError(t, err)
					p, ok := provider.(acme.Provisioner)
					require.True(t, ok)
					require.NoError(t, order.FinalizeMTC(ctx, x.store, x.csr, x.auth, x.gate, p))
				}
				processing, err := x.store.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, processing.Status)
				require.NotNil(t, processing.MTC)
				selected, options, err := x.runtime.selector.forOrigin(ctx, processing.MTC.Origin)
				require.NoError(t, err)
				require.Equal(t, number, options.Runtime.Trust.LogNumber)
				_, err = selected.Worker.Step(ctx)
				require.NoError(t, err)
				completion, err := acme.NewMTCCompletionService(x.store, x.auth, selected.Issuer, 2)
				require.NoError(t, err)
				count, err := completion.Step(ctx)
				require.NoError(t, err)
				require.Equal(t, 1, count)
				valid, err := x.store.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, valid.Status)
				cert, err := x.store.GetCertificate(ctx, valid.CertificateID)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48, cert.Leaf.SerialNumber.Uint64())
				orders, leaves = append(orders, valid), append(leaves, cert.Leaf)
				var stranded *acme.Order
				var fixed acme.MTCOrderIssuer
				if number == 1 {
					stranded = x.readyOrder(t)
					wire, err := x.client.FetchMTCOrderContext(ctx, x.baseURL+"/order/"+stranded.ID, 65536)
					require.NoError(t, err)
					require.Error(t, x.client.FinalizeMTCOrderContext(ctx, wire.FinalizeURL, x.csr), "full journal must not append")
					stranded, err = x.store.GetOrder(ctx, stranded.ID)
					require.NoError(t, err)
					require.NotNil(t, stranded.MTC)
					require.Equal(t, valid.MTC.Origin, stranded.MTC.Origin)
					fixed, err = stranded.SelectMTCIssuer(ctx, x.gate)
					require.NoError(t, err)
				}
				if number < 3 {
					_, err = x.runtime.selector.family.Rotate(ctx, number, x.runtime.views,
						options.Runtime.Trust.CAPublic, options.Runtime.Trust.MirrorID, options.Runtime.Trust.MirrorPublic)
					require.NoError(t, err)
				}
				if stranded != nil {
					again, err := acme.SelectMTCOrderIssuer(ctx, fixed, nil)
					require.NoError(t, err)
					require.Equal(t, stranded.MTC.Origin, again.Origin(), "returned engines remain fixed")
					closed, err := x.client.FetchMTCOrderContext(ctx, x.baseURL+"/order/"+stranded.ID, 65536)
					require.NoError(t, err)
					require.Equal(t, acme.StatusInvalid, closed.Status)
					require.Error(t, x.client.FinalizeMTCOrderContext(ctx, closed.FinalizeURL, x.csr))
					next, _, err := x.runtime.selector.current(ctx)
					require.NoError(t, err)
					state, err := next.Journal.State()
					require.NoError(t, err)
					require.Zero(t, state.Size, "closed reservation must not fall back to the current journal")
					require.NoError(t, next.Close())
				}
				require.NoError(t, selected.Close())
			}
			manager, err := landmark.NewFamily(x.runtime.selector.family, ledger.FamilyLandmarkOptions{
				Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 4, MaxActive: 8,
			})
			require.NoError(t, err)
			now := time.Now().UTC().Truncate(time.Second)
			// Drive the shared cadence explicitly. Three journals need three
			// distinct allocation instants, not three steps at the same instant.
			for i := range 3 {
				changed, err := manager.Step(now.Add(time.Duration(i-2) * time.Second))
				require.NoError(t, err)
				require.True(t, changed)
			}
			var relatives [][]byte
			for _, order := range orders {
				selected, _, err := x.runtime.selector.forOrigin(ctx, order.MTC.Origin)
				require.NoError(t, err)
				relative, err := selected.Issuer.CompleteLandmarkRelative(ctx, order.MTC.RequestID, now)
				require.NoError(t, err)
				relatives = append(relatives, relative)
				require.NoError(t, selected.Close())
			}
			x.runtime.stopGuard()
			x.runtime.stopMirror()
			callsGuard, callsMirror := x.runtime.guardCalls.Load(), x.runtime.mirrorCalls.Load()
			for i, order := range orders {
				url := x.baseURL + "/certificate/" + order.CertificateID
				bundle, err := x.client.FetchMTCBundleContext(ctx, url, 65536)
				require.NoError(t, err)
				require.True(t, bytes.Equal(leaves[i].Raw, mtcFamilyBundleLeaf(t, bundle)),
					"downloaded standalone must equal the stored issuance")
				require.Len(t, bundle.AlternateURLs, 1)
				compact, err := x.client.FetchMTCBundleContext(ctx, bundle.AlternateURLs[0], 65536)
				require.NoError(t, err)
				require.False(t, compact.Pending)
				require.True(t, bytes.Equal(relatives[i], mtcFamilyBundleLeaf(t, compact)),
					"downloaded compact form must belong to the same historical journal")
			}
			foreign, err := NewACMEClient(x.baseURL+"/directory", nil, WithTransport(x.server.Client().Transport))
			require.NoError(t, err)
			_, err = foreign.FetchMTCBundleContext(ctx, x.baseURL+"/certificate/"+orders[0].CertificateID, 65536)
			require.Error(t, err)
			require.Error(t, foreign.RevokeMTCCertificateContext(ctx, leaves[0].Raw, nil))
			// Revocation is tested with CRL generation disabled here; aggregate
			// family CRL publication has its own required qualification.
			require.NoError(t, x.client.RevokeMTCCertificateContext(ctx, relatives[0], nil))
			require.NoError(t, x.client.RevokeMTCCertificateContext(ctx, leaves[1].Raw, nil))
			for _, leaf := range leaves[:2] {
				revoked, err := x.auth.IsRevoked(leaf.SerialNumber.String())
				require.NoError(t, err)
				require.True(t, revoked)
			}
			require.Equal(t, callsGuard, x.runtime.guardCalls.Load())
			require.Equal(t, callsMirror, x.runtime.mirrorCalls.Load())
			_, current, err := x.runtime.selector.family.Current(ctx)
			require.NoError(t, err)
			require.Equal(t, uint16(3), current)
		})
	}
}

func TestMTCFamilyOrderSelectionRefusals(t *testing.T) {
	x := newMTCFamilyACMEFixture(t, "bbolt")
	order := x.readyOrder(t)
	selected, err := order.SelectMTCIssuer(t.Context(), x.gate)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = order.SelectMTCIssuer(ctx, x.gate)
	require.ErrorIs(t, err, context.Canceled)
	foreign := *order
	foreign.ProvisionerID = "foreign"
	_, err = foreign.SelectMTCIssuer(t.Context(), x.gate)
	require.Error(t, err)
	for _, origin := range []string{"", selected.Origin() + "0", "oid/9.0.1"} {
		bound := *order
		bound.MTC = &acme.MTCOrderBinding{Origin: origin, RequestID: [32]byte{1}, CSRHash: [32]byte{2}}
		_, err := bound.SelectMTCIssuer(t.Context(), x.gate)
		require.Error(t, err)
	}
	// An unsupported lifecycle binding fails after wrapper acquisition. Its
	// cleanup must leave the real owner handles available for later selection.
	prior := x.runtime.selector.lifecycle
	x.runtime.selector.lifecycle = &mtcLegacyLifecycleValidator{}
	_, err = x.gate.family.selectIssuer(t.Context(), "")
	require.ErrorIs(t, err, errMTCServices)
	x.runtime.selector.lifecycle = prior
	_, err = x.gate.family.selectIssuer(t.Context(), "")
	require.NoError(t, err)
	x.gate.active.Store(false)
	require.False(t, selected.(*mtcIssuerGate).available())
	require.True(t, selected.(*mtcIssuerGate).readable())
	x.gate.service.Store(nil)
	require.False(t, selected.(*mtcIssuerGate).readable())
}
