// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/x509"
	"github.com/google/uuid"
	"io"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

func successorRouted(w http.ResponseWriter, r *http.Request, rekey bool) bool {
	a, ok := authority.FromContext(r.Context())
	if !ok || !a.UsesIssuerRuntime() {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	chain, id, err := routeHolder(w, r, a, rekey)
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	writeRoutedResponse(w, r, a, chain, id.String())
	return true
}

func routeHolder(w http.ResponseWriter, r *http.Request, a *authority.Authority, rekey bool) ([]*x509.Certificate, uuid.UUID, error) {
	invalid := errs.BadRequest("invalid renewal envelope")
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.RenewMethod)
	markers := r.Header.Values("Bigfoot-Proof")
	auth := r.Header.Values(authorizationHeader)
	policy := a.GetConfig().EffectiveSLHProofPolicy()
	slh, err := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if err != nil || r.URL.RawQuery != "" || len(markers) > 1 || len(auth) > 1 || len(r.Header.Values("Content-Type")) > 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, uuid.Nil, invalid
	}
	if slh {
		if len(markers)+len(auth) != 0 || !a.GetConfig().SLHProofActive() {
			return nil, uuid.Nil, invalid
		}
		envelope, err := ReadSLHProofV1Envelope(r, policy)
		if err != nil {
			return nil, uuid.Nil, invalid
		}
		return a.RenewRoutedSLH(ctx, authority.SLHProofV1RenewRequest(envelope), rekey)
	}
	pair := len(markers) == 1
	if pair && markers[0] != "composite-x5c" {
		return nil, uuid.Nil, invalid
	}
	var token, encoded string
	fields := map[string]any{}
	limit := a.MaxCompositeRequestBytes()
	if rekey {
		fields["csr"] = &encoded
	}
	if len(auth) > 0 {
		scheme, value, ok := strings.Cut(auth[0], " ")
		if !ok || !strings.EqualFold(scheme, bearerScheme) || value == "" || strings.ContainsAny(value, " \t,") || !pair && rekey {
			return nil, uuid.Nil, invalid
		}
		token = value
	} else if pair {
		fields["token"] = &token
		limit = a.MaxCompositeLifecycleBytes()
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil, uuid.Nil, invalid
	}
	if len(bytes.TrimSpace(raw)) != 0 && (len(fields) == 0 || readExactFields(bytes.NewReader(raw), fields) != nil) {
		return nil, uuid.Nil, invalid
	}
	var csr []byte
	if rekey {
		req, err := routedCSR(encoded)
		if err != nil {
			return nil, uuid.Nil, err
		}
		csr = req.Raw
	}
	if pair || len(auth) > 0 {
		if token == "" {
			return nil, uuid.Nil, invalid
		}
		return a.RenewRoutedToken(ctx, token, pair, csr)
	}
	return a.RenewRoutedPeer(ctx, r.TLS, csr)
}
