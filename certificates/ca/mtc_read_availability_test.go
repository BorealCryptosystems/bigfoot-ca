// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/stretchr/testify/require"
)

func readMTCTestResource(t *testing.T, client *http.Client, url string, status int) []byte {
	t.Helper()
	response, err := client.Get(url)
	require.NoError(t, err)
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	require.NoError(t, response.Body.Close())
	require.NoError(t, readErr)
	require.LessOrEqual(t, len(data), 64<<10)
	require.Equal(t, status, response.StatusCode, "%s: %s", url, data)
	if status == http.StatusServiceUnavailable {
		require.Equal(t, "no-store", response.Header.Get("Cache-Control"))
	}
	return data
}

func TestMTCGuardFailurePreservesReadServices(t *testing.T) {
	_, configure := testMTCPublicConfig(t, 4*time.Second)
	runConfiguredMTCServiceCase(t, nil, configure, func(t *testing.T, ca *CA, err error,
		cfg *config.Config, options mtcOptions, listeners []net.Listener,
	) {
		require.NoError(t, err)
		ctx := t.Context()
		runtime := ca.mtc.runtime
		request := idleSubmit(t, ca, 1)
		advanced, err := runtime.Worker.Step(ctx)
		require.NoError(t, err)
		require.True(t, advanced)
		advanced, err = runtime.Landmark.Step(time.Now())
		require.NoError(t, err)
		require.True(t, advanced)
		original, err := runtime.Issuer.Complete(ctx, request, time.Now())
		require.NoError(t, err)
		relative, err := runtime.Issuer.CompleteLandmarkRelative(ctx, request, time.Now())
		require.NoError(t, err)
		pending := idleSubmit(t, ca, 2)
		advanced, err = runtime.Worker.Step(ctx)
		require.NoError(t, err)
		require.True(t, advanced)
		before, err := runtime.Journal.State()
		require.NoError(t, err)
		initialCRL, err := ca.auth.GetCertificateRevocationList()
		require.NoError(t, err)
		for _, listener := range listeners {
			require.NoError(t, listener.Close())
		}
		// Stop the actual independent guard, not the issuer or its stores.
		require.NoError(t, options.Runtime.Guard.(caTestGuard).store.Close())
		ca.mtc.options.MaxRetries = 0
		result := make(chan error, 1)
		go func() { result <- ca.Run() }()
		defer func() {
			require.NoError(t, ca.Stop())
			select {
			case <-result:
			case <-time.After(300 * time.Second):
				t.Error("CA did not stop after explicit shutdown")
			}
		}()
		deadline := time.NewTimer(300 * time.Second)
		defer deadline.Stop()
		for ca.mtc.gate.service.Load() == nil || ca.mtc.gate.active.Load() {
			select {
			case err := <-result:
				result <- err
				t.Fatalf("checkpoint failure stopped the read servers: %v", err)
			case <-deadline.C:
				t.Fatal("checkpoint failure did not close issuance")
			case <-time.After(10 * time.Millisecond):
			}
		}
		select {
		case <-ca.srv.ServeReady():
		case <-deadline.C:
			t.Fatal("read listener did not start")
		}
		leaf, err := x509.ParseCertificate(ca.opts.tlsConfig.Certificates[0].Certificate[0])
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		client := &http.Client{
			Timeout: 300 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13,
			}},
		}
		defer client.CloseIdleConnections()
		_, port, err := net.SplitHostPort(cfg.Address)
		require.NoError(t, err)
		readMTCTestResource(t, client, "https://localhost:"+port+"/health", http.StatusOK)
		require.ErrorContains(t, ca.MTCServiceError(), "checkpoint worker")
		require.ErrorContains(t, ca.MTCServiceError(), "remote service unavailable")
		require.NotEmpty(t, ca.mtc.gate.CertificatePropertiesPEM())
		got, properties, err := ca.mtc.gate.CompleteLandmarkRelative(ctx, request)
		require.NoError(t, err)
		require.Equal(t, relative, got)
		require.NotEmpty(t, properties)
		_, _, err = ca.mtc.gate.CompleteLandmarkRelative(ctx, pending)
		require.ErrorIs(t, err, issuer.ErrPending)
		_, foundPending, err := runtime.Issuer.StoredACMECertificate(pending)
		require.NoError(t, err)
		require.False(t, foundPending)
		got, found, err := runtime.Issuer.VerifiedStoredACMECertificate(ctx, request, time.Now())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, original, got)
		_, err = ca.mtc.gate.SubmitACMEMTCWithContext(ctx, [32]byte{2}, "", nil, provisioner.SignOptions{})
		require.ErrorIs(t, err, errMTCUnavailable)
		for {
			current, err := ca.auth.GetCertificateRevocationList()
			require.NoError(t, err)
			if current.Number > initialCRL.Number {
				break
			}
			select {
			case err := <-result:
				result <- err
				t.Fatalf("read services stopped: %v", err)
			case <-deadline.C:
				t.Fatal("CRL renewal stopped with the checkpoint worker")
			case <-time.After(25 * time.Millisecond):
			}
		}
		after, err := runtime.Journal.State()
		require.NoError(t, err)
		require.Equal(t, before, after)
	})
}

func TestMTCHistoricalTilesRemainAfterFreshnessExpiry(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil, func(t *testing.T, ca *CA, err error,
		_ *config.Config, options mtcOptions, _ []net.Listener,
	) {
		require.NoError(t, err)
		idleSubmit(t, ca, 1)
		advanced, err := ca.mtc.runtime.Worker.Step(t.Context())
		require.NoError(t, err)
		require.True(t, advanced)
		public := idleSource(t, ca, "")
		require.NoError(t, public.Promote(t.Context()))
		server := httptest.NewTLSServer(public.Handler())
		defer server.Close()
		client := server.Client()
		client.Timeout = 300 * time.Second
		path := server.URL + "/1/tile/entries/000.p/1"
		original := readMTCTestResource(t, client, path, http.StatusOK)
		require.NoError(t, options.Runtime.Guard.(caTestGuard).store.Close())
		// Let the real receipt age expire; no forged clock or timestamp.
		time.Sleep(public.MaxCheckpointAge + 100*time.Millisecond)
		readMTCTestResource(t, client, server.URL+"/1/checkpoint", http.StatusServiceUnavailable)
		readMTCTestResource(t, client, server.URL+"/1/ldp?st=0&ed=1", http.StatusServiceUnavailable)
		require.Equal(t, original, readMTCTestResource(t, client, path, http.StatusOK))
		readMTCTestResource(t, client, server.URL+"/1/tile/entries/000.p/2", http.StatusServiceUnavailable)
		// Reconstruct the distributor from the original durable receipt.
		// Its failed refresh must not hide the authenticated historical tile.
		reopened := idleSource(t, ca, "")
		require.Error(t, reopened.Promote(t.Context()))
		reopenedServer := httptest.NewTLSServer(reopened.Handler())
		defer reopenedServer.Close()
		reopenedClient := reopenedServer.Client()
		reopenedClient.Timeout = 300 * time.Second
		require.Equal(t, original, readMTCTestResource(t, reopenedClient,
			reopenedServer.URL+"/1/tile/entries/000.p/1", http.StatusOK))
		readMTCTestResource(t, reopenedClient, reopenedServer.URL+"/1/checkpoint", http.StatusServiceUnavailable)
	})
}
