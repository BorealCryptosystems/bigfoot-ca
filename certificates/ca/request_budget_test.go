// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCAClientRequestBudgets(t *testing.T) {
	instance, listener, directory := budgetACMEAuthority(t)
	serveBudgetListener(t, instance, instance.acmeSrv, listener)
	endpoint := "https://" + listener.Addr().String()
	roots := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: instance.auth.GetRootCertificates()[0].Raw,
	})
	key, err := newACMEAccountKey("ES256")
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		options []ClientOption
		want    time.Duration
	}{
		{name: "default", want: 300 * time.Second},
		{name: "explicit", options: []ClientOption{WithTimeout(time.Second)}, want: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := append([]ClientOption{WithNoDefaultIdentity(), WithCABundle(roots)}, tc.options...)
			client, err := NewClient(endpoint, options...)
			require.NoError(t, err)
			admin, err := NewAdminClient(endpoint, options...)
			require.NoError(t, err)
			acme, err := newACMEClientWithKey(directory, key, options...)
			require.NoError(t, err)
			for _, c := range []*http.Client{client.client.Client, admin.client.Client, acme.client} {
				defer c.CloseIdleConnections()
				require.Equal(t, tc.want, c.Timeout)
				transport, ok := c.Transport.(*http.Transport)
				require.True(t, ok)
				require.Equal(t, 300*time.Second, transport.TLSHandshakeTimeout)
			}
		})
	}
}

func TestFingerprintBootstrapBudget(t *testing.T) {
	for _, tc := range []struct{ timeout, want time.Duration }{
		{0, 300 * time.Second},
		{time.Second, time.Second},
		{600 * time.Second, 300 * time.Second},
	} {
		bootstrap := newInsecureClient(tc.timeout)
		require.Equal(t, tc.want, bootstrap.Client.Timeout)
		require.Equal(t, 300*time.Second, bootstrap.Client.Transport.(*http.Transport).TLSHandshakeTimeout)
		require.ErrorIs(t, bootstrap.Client.CheckRedirect(nil, nil), http.ErrUseLastResponse)
	}
}
