// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/stretchr/testify/require"
)

func TestMTCSingleConfiguredGenerationUpdate(t *testing.T) {
	var document truststate.TrustGenerationV1
	runConfiguredMTCServiceCaseWithStopHook(t, nil, func(cfg *config.Config) {
		_, port, err := net.SplitHostPort(cfg.MTC.Distribution.Address)
		require.NoError(t, err)
		origin := "https://" + net.JoinHostPort(cfg.MTC.Distribution.ServerName, port)
		cfg.MTC.Distribution.TrustUpdateOrigin = origin
		document = configureGenerationLifecycle(t, cfg, func(d *truststate.TrustGenerationV1) {
			d.Validation = truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"}
		})
	}, func(t *testing.T, instance *CA, creation error, cfg *config.Config, _ mtcOptions, listeners []net.Listener) {
		checkMTCSingleGenerationUpdate(t, instance, creation, cfg, listeners, document)
	}, nil)
}

func checkMTCSingleGenerationUpdate(t *testing.T, instance *CA, creation error, cfg *config.Config,
	listeners []net.Listener, document truststate.TrustGenerationV1,
) {
	t.Helper()
	require.NoError(t, creation)
	roots := x509.NewCertPool()
	root, err := os.ReadFile(cfg.MTC.Distribution.ClientRoot)
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(root))
	identity, err := loadMTCClientIdentity(cfg.MTC.Lifecycle.ClientCert, cfg.MTC.Lifecycle.ClientKey, []byte("password"))
	require.NoError(t, err)
	wire := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{identity},
	}}
	defer wire.CloseIdleConnections()
	client := &http.Client{Transport: wire, Timeout: 300 * time.Second}
	done := make(chan error, 1)
	go func() { done <- instance.mtcDistributionSrv.Serve(listeners[2]) }()
	address := cfg.MTC.Distribution.TrustUpdateOrigin + "/internal/mtc/trust/state"
	status, body, err := mtcFamilyHTTPRead(client, http.MethodGet, address)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	var record truststate.GenerationWireRecord
	require.NoError(t, json.Unmarshal(body, &record))
	payload, err := truststate.EncodeTrustGenerationV1(document, time.Now(), cfg.MTC.Lifecycle.MaxPolicyBytes)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(payload), record.Digest)
	status, _, err = mtcFamilyHTTPRead(client, http.MethodPost, address)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, status)
	require.NoError(t, instance.Stop())
	require.ErrorIs(t, <-done, http.ErrServerClosed)
}

func TestMTCSharedGenerationAndInventory(t *testing.T) {
	for _, backend := range []struct{ name, prefix string }{
		{"postgresql", "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{"mysql", "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared nosql stores")
			}
			var document truststate.TrustGenerationV1
			runConfiguredMTCServiceCaseWithStopHook(t, func(t *testing.T, cfg *config.Config) {
				_, port, err := net.SplitHostPort(cfg.MTC.Distribution.Address)
				require.NoError(t, err)
				origin := "https://" + net.JoinHostPort(cfg.MTC.Distribution.ServerName, port)
				cfg.MTC.Distribution.TrustUpdateOrigin = origin
				document = configureGenerationLifecycleStores(t, cfg, func() { prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix) }, func(d *truststate.TrustGenerationV1) {
					d.Validation = truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"}
				})
			}, nil, func(t *testing.T, instance *CA, creation error, cfg *config.Config, _ mtcOptions, listeners []net.Listener) {
				checkMTCSingleGenerationUpdate(t, instance, creation, cfg, listeners, document)
				// The helper stopped the real owner. Inventory must only read that store.
				report, err := InspectMTCInventory(t.Context(), cfg, time.Now(), 100, 1<<20, 300*time.Second)
				require.NoError(t, err)
				require.Equal(t, "mtc", report.Kind)
				require.Len(t, report.Logs, 1)
				require.Equal(t, cfg.MTC.LogNumber, report.CurrentLog)
				require.Zero(t, report.Logs[0].State.Size)
				_, err = InspectMTCInventory(t.Context(), cfg, time.Now(), 100, 1, 300*time.Second)
				require.Error(t, err, "report byte bound must apply on shared stores")
			}, nil)
		})
	}
}
