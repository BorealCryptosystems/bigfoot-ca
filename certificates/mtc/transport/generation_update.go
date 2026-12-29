// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql/database"
)

// GenerationService identifies the configured HTTPS publication endpoint.
// CertificateDER is its public TLS leaf, never a private key. The caller must
// serve the handler with that identity and verified client authentication.
// A renewed leaf with the same SPKI needs no trust-generation replacement.
type GenerationService struct {
	Origin           string
	CertificateDER   []byte
	MaxResponseBytes int64
}

// NewPrivateGenerationTrustUpdateHandler exposes the existing private read
// route for the new-instance generation format. It never initializes, repairs
// or applies a generation, and refuses publication under another service key.
func NewPrivateGenerationTrustUpdateHandler(store *truststate.GenerationStore, service GenerationService,
	readerFingerprint [32]byte, limits Limits,
) (http.Handler, error) {
	if store == nil || len(service.CertificateDER) == 0 || len(service.CertificateDER) > database.MaxBoundedGetValueBytes ||
		service.MaxResponseBytes <= 0 || service.MaxResponseBytes > 2*database.MaxBoundedGetValueBytes+4096 {
		return nil, errInput
	}
	origin, err := url.Parse(service.Origin)
	if err != nil || !canonicalPublicURL(service.Origin, true) || origin.Path != "" || origin.ForceQuery {
		return nil, errInput
	}
	leaf, err := x509.ParseCertificate(service.CertificateDER)
	if err != nil || leaf.VerifyHostname(origin.Hostname()) != nil {
		return nil, errInput
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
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
			r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		value, err := store.PublicationSnapshot(r.Context(), service.Origin, spki, time.Now())
		if err != nil {
			http.Error(w, "trust unavailable", http.StatusServiceUnavailable)
			return
		}
		data, err := json.Marshal(value)
		if err != nil || int64(len(data)) > service.MaxResponseBytes {
			http.Error(w, "trust response unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if _, err := w.Write(data); err != nil {
			slog.Debug("MTC trust response interrupted", "error", err)
		}
	}), nil
}

// GenerationUpdateClient fetches from one independently approved mTLS origin.
// Fetch prepares a validated, owned result; installation remains an explicit
// ApplyGeneration call. It makes one request without redirects or retries.
type GenerationUpdateClient struct {
	RPC   *Client
	Store *truststate.GenerationStore
}

func (client GenerationUpdateClient) Fetch(ctx context.Context, approval truststate.TrustTransitionApproval,
	evidence []byte,
) (*truststate.PreparedGeneration, error) {
	if ctx == nil || client.RPC == nil || client.RPC.http == nil || client.RPC.public || client.Store == nil ||
		approval.PolicyVersion == 0 || approval.ServiceSPKI == ([32]byte{}) || approval.Validation.Mode != "delegated" ||
		approval.Validation.Role != "subtree-validation-authority" || approval.Validation.Origin != client.RPC.base ||
		client.RPC.options.MaxResponseBytes > 2*database.MaxBoundedGetValueBytes+4096 {
		return nil, errInput
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.RPC.base+"/internal/mtc/trust/state", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.RPC.http.Do(request)
	if err != nil {
		return nil, err
	}
	prepared, err := client.Store.PrepareDelegatedGeneration(ctx, response, approval, evidence, time.Now(), client.RPC.options.MaxResponseBytes)
	if err != nil {
		return nil, errors.Join(ErrRemote, err)
	}
	return prepared, nil
}
