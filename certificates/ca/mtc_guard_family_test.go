// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMTCGuardFamilyService(t *testing.T) {
	cfg, roots, client, wrong := mtcLabFixture(t)
	cfg.LastLogNumber = 2
	encoded, err := json.Marshal(cfg)
	require.NoError(t, err)
	parsed, err := parseMTCLabConfig(encoded)
	require.NoError(t, err)
	require.Equal(t, cfg.LastLogNumber, parsed.LastLogNumber)
	for _, change := range []func(*mtcLabConfig){
		func(c *mtcLabConfig) { c.LogNumber = 2 },
		func(c *mtcLabConfig) { c.LastLogNumber = 1 },
		func(c *mtcLabConfig) { c.MaxEntries = 0 },
		func(c *mtcLabConfig) { c.MaxReservations = c.MaxEntries - 1 },
		func(c *mtcLabConfig) { c.Role = "unknown" },
	} {
		invalid := cfg
		change(&invalid)
		_, err := invalid.validate()
		require.Error(t, err)
	}
	// Family guards support the fenced protocol; its configured form must
	// not be rejected as it was before the service implemented it.
	fenced := cfg
	fenced.FencedProtocol = true
	_, err = fenced.validate()
	require.NoError(t, err)
	for range 2 {
		service, err := openMTCLabService(cfg, []byte("password"))
		require.NoError(t, err)
		finished := make(chan error, 1)
		go func() {
			finished <- service.server.Serve(tls.NewListener(service.listener, service.server.TLSConfig))
		}()
		func() {
			defer func() {
				require.NoError(t, service.server.Close())
				require.True(t, errors.Is(<-finished, http.ErrServerClosed))
				require.NoError(t, service.closeStore())
			}()
			for _, peer := range []struct {
				identity tls.Certificate
				status   int
			}{
				{client, http.StatusOK}, {wrong, http.StatusForbidden},
			} {
				transport := &http.Transport{TLSClientConfig: &tls.Config{
					MinVersion:   tls.VersionTLS13,
					RootCAs:      roots,
					Certificates: []tls.Certificate{peer.identity},
				}}
				defer transport.CloseIdleConnections()
				httpClient := &http.Client{Transport: transport, Timeout: 300 * time.Second}
				response, err := httpClient.Get("https://" + service.listener.Addr().String() + "/internal/mtc/guard/2/latest")
				require.NoError(t, err)
				require.NoError(t, response.Body.Close())
				require.Equal(t, peer.status, response.StatusCode)
			}
		}()
	}
}
