// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCAClientRequestBudgets(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/directory" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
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
			client, err := NewClient(server.URL, options...)
			require.NoError(t, err)
			admin, err := NewAdminClient(server.URL, options...)
			require.NoError(t, err)
			acme, err := newACMEClientWithKey(server.URL+"/directory", key, options...)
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
