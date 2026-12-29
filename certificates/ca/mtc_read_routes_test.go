// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/stretchr/testify/require"
)

func TestMTCHTTPReadsAndRevocationAfterCheckpointFailure(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		cfg.MTC.Lifecycle = nil
		cfg.CRL = &config.CRLConfig{
			Enabled: true, GenerateOnRevoke: true,
			CacheDuration: &provisioner.Duration{Duration: 5 * time.Minute},
		}
	}, func(t *testing.T, ca *CA, err error, cfg *config.Config, internal mtcOptions, listeners []net.Listener) {
		require.NoError(t, err)
		ca.mtc.options.MaxRetries = 0
		ctx, cancel := context.WithCancel(t.Context())
		workers := make(chan error, 1)
		go func() { workers <- ca.mtc.run(ctx) }()
		server := make(chan error, 1)
		go func() { server <- ca.acmeSrv.Serve(listeners[1]) }()
		defer func() {
			cancel()
			require.NoError(t, ca.Stop())
			require.NoError(t, <-workers)
			require.ErrorIs(t, <-server, http.ErrServerClosed)
		}()
		require.Eventually(t, ca.mtc.gate.available, 300*time.Second, 10*time.Millisecond)
		base := cfg.ACMEPublicURL + "/acme/mtc-test"
		client, err := NewACMEClient(base+"/directory", nil, WithRootFile(cfg.MTC.TransportRoot))
		require.NoError(t, err)
		pair := issueRevocationPair(t, ca, client, base)
		note, err := internal.Runtime.Mirror.(caTestMirror).replica.CheckpointNote()
		require.NoError(t, err)
		pair.subtree = revocationSubtree(t, ca, pair, internal.Runtime.Trust, note)
		before, err := ca.mtc.runtime.Journal.State()
		require.NoError(t, err)
		require.NoError(t, internal.Runtime.Guard.(caTestGuard).store.Close())
		require.Eventually(t, func() bool { return ca.MTCServiceError() != nil }, 300*time.Second, 10*time.Millisecond)
		require.False(t, ca.mtc.gate.available())
		for _, item := range []struct {
			url string
			der []byte
		}{
			{pair.standaloneURL, pair.standalone.Raw},
			{pair.relativeURL, pair.relative.Raw},
		} {
			bundle, err := client.FetchMTCBundle(item.url, 64<<10)
			require.NoError(t, err)
			require.False(t, bundle.Pending)
			require.True(t, bytes.Contains(bundle.PEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: item.der})))
		}
		require.NoError(t, client.RevokeMTCCertificate(pair.relative.Raw, nil))
		revoked, err := ca.auth.IsRevoked(pair.standalone.SerialNumber.String())
		require.NoError(t, err)
		require.True(t, revoked)
		checkRevocationCRL(t, ca, internal.Runtime.Trust, pair, true)
		after, err := ca.mtc.runtime.Journal.State()
		require.NoError(t, err)
		require.Equal(t, before, after)
	})
}
