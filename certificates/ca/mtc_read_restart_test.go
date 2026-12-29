// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/stretchr/testify/require"
)

func TestMTCReadServicesReopenWithUnavailableGuard(t *testing.T) {
	_, configure := testMTCPublicConfig(t, time.Minute)
	runConfiguredMTCServiceCase(t, nil, configure, func(t *testing.T, original *CA, err error,
		cfg *config.Config, options mtcOptions, _ []net.Listener,
	) {
		require.NoError(t, err)
		request := idleSubmit(t, original, 1)
		advanced, err := original.mtc.runtime.Worker.Step(t.Context())
		require.NoError(t, err)
		require.True(t, advanced)
		advanced, err = original.mtc.runtime.Landmark.Step(time.Now())
		require.NoError(t, err)
		require.True(t, advanced)
		standalone, err := original.mtc.runtime.Issuer.Complete(t.Context(), request, time.Now())
		require.NoError(t, err)
		relative, err := original.mtc.runtime.Issuer.CompleteLandmarkRelative(t.Context(), request, time.Now())
		require.NoError(t, err)
		head, err := original.mtc.runtime.Journal.State()
		require.NoError(t, err)
		published, note, found, err := original.mtc.runtime.Journal.PublishedCheckpoint()
		require.NoError(t, err)
		require.True(t, found)
		previousCRL, err := original.auth.GetCertificateRevocationList()
		require.NoError(t, err)
		tlsConfig := original.opts.tlsConfig.Clone()
		require.NoError(t, original.Stop())
		require.NoError(t, options.Runtime.Guard.(caTestGuard).store.Close())
		wrong := *cfg
		wrongMTC := *cfg.MTC
		wrong.MTC = &wrongMTC
		wrongMTC.LogNumber++
		rejected, err := New(&wrong, WithTLSConfig(tlsConfig))
		require.Error(t, err)
		require.Nil(t, rejected)
		reopened, err := New(cfg, WithTLSConfig(tlsConfig))
		require.NoError(t, err, "unavailable checkpoint guard must not prevent historical reads")
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		defer func() {
			cancel()
			require.NoError(t, reopened.Stop())
			require.NoError(t, <-result)
		}()
		require.False(t, reopened.mtc.gate.available())
		go func() { result <- reopened.mtc.run(ctx) }()
		require.Eventually(t, func() bool { return reopened.MTCServiceError() != nil }, 300*time.Second, 10*time.Millisecond)
		require.False(t, reopened.mtc.gate.available())
		require.NotEmpty(t, reopened.mtc.gate.CertificatePropertiesPEM())
		require.ErrorIs(t, reopened.mtc.crlRefresh(ctx), errMTCUnavailable)
		retainedCRL, err := reopened.auth.GetCertificateRevocationList()
		require.NoError(t, err)
		require.Equal(t, previousCRL, retainedCRL)
		got, _, err := reopened.mtc.gate.CompleteLandmarkRelative(ctx, request)
		require.NoError(t, err)
		require.Equal(t, relative, got)
		got, found, err = reopened.mtc.runtime.Issuer.VerifiedStoredACMECertificate(ctx, request, time.Now())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, standalone, got)
		after, err := reopened.mtc.runtime.Journal.State()
		require.NoError(t, err)
		require.Equal(t, head, after)
		after, got, found, err = reopened.mtc.runtime.Journal.PublishedCheckpoint()
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, published, after)
		require.Equal(t, note, got)
	})
}
