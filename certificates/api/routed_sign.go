// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// The selector is part of the authenticated envelope. Never try another
// parser or fall back to the listener signer on a managed authority.
func signRouted(w http.ResponseWriter, r *http.Request) bool {
	a, ok := authority.FromContext(r.Context())
	if !ok || !a.UsesIssuerRuntime() {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	var body SignRequest
	var raw json.RawMessage
	r.Body = http.MaxBytesReader(w, r.Body, config.MaxConfigurationFileSize)
	if r.URL.RawQuery != "" || readSignEnvelope(r.Body, &body, &body.CsrPEM, &raw) != nil || body.Validate() != nil {
		render.Error(w, r, errs.BadRequest("invalid signing envelope"))
		return true
	}
	var selector []string
	if raw != nil {
		var id string
		if json.Unmarshal(raw, &id) != nil || id == "" {
			render.Error(w, r, errs.BadRequest("invalid issuer generation"))
			return true
		}
		selector = []string{id}
	}
	opts := provisioner.SignOptions{
		NotBefore:    body.NotBefore,
		NotAfter:     body.NotAfter,
		TemplateData: body.TemplateData,
	}
	chain, id, err := a.SignRouted(r.Context(), body.CsrPEM.CertificateRequest, opts, body.OTT, selector)
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	pem := certChainToPEM(chain)
	render.JSONStatus(w, r, &SignResponse{
		ServerPEM:    pem[0],
		CaPEM:        pem[1],
		CertChainPEM: pem,
		TLSOptions:   a.GetTLSOptions(),
		IssuanceID:   id.String(),
	}, http.StatusCreated)
	return true
}
