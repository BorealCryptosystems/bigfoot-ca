// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"math"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

type trustRecord struct {
	Identity string
	Version  uint64
	Digest   [32]byte
	Payload  []byte
}

// NewPrivateTrustUpdateHandler serves one bounded trust configuration over a
// separate mTLS read plane. It does not accept configuration writes or start a
// listener. Administrative updates are performed through the already
// authenticated operator path that calls Store.ApplyAuthenticated.
func NewPrivateTrustUpdateHandler(store *truststate.Store,
	readerFingerprint [32]byte, limits Limits,
) (http.Handler, error) {
	if store == nil || store.Identity() == "" {
		return nil, errInput
	}
	access, err := newAdmission(readerFingerprint, limits)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !access.enter(w, r) {
			return
		}
		defer access.leave()
		if r.Method != http.MethodGet || r.URL.Path != "/internal/mtc/trust/state" ||
			r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
			http.NotFound(w, r)
			return
		}
		value, err := store.Snapshot()
		if err != nil {
			http.Error(w, "trust unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, trustRecord{
			Identity: store.Identity(), Version: value.Version,
			Digest: value.Digest, Payload: value.Payload,
		})
	}), nil
}

// TrustUpdateClient fetches from one pinned HTTPS origin with mTLS and then
// applies the complete policy only after concrete policy validation. Client.NewClient
// disables proxies and redirects and requires verified TLS roots and identity.
type TrustUpdateClient struct {
	RPC      *Client
	Store    *truststate.Store
	Identity string
}

func (client TrustUpdateClient) Fetch(ctx context.Context) error {
	if client.RPC == nil || client.Store == nil ||
		client.Identity == "" || client.Identity != client.Store.Identity() ||
		client.RPC.options.MaxResponseBytes > math.MaxInt ||
		ctx == nil {
		return errInput
	}
	var response trustRecord
	_, err := client.RPC.call(ctx, http.MethodGet,
		"/internal/mtc/trust/state", nil, &response)
	if err != nil {
		return err
	}
	if response.Identity != client.Identity || response.Version == 0 ||
		sha256.Sum256(response.Payload) != response.Digest {
		return ErrRemote
	}
	return client.Store.ApplyAuthenticated(response.Version,
		response.Payload, ValidateTrustPolicyForIdentity(client.Identity,
			int(client.RPC.options.MaxResponseBytes)))
}
