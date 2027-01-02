// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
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
	policy := a.GetConfig().EffectiveSLHProofPolicy()
	selected, mediaErr := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if mediaErr != nil || r.URL.RawQuery != "" || len(r.Header.Values("Bigfoot-Proof")) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Content-Type")) > 1 {
		render.Error(w, r, errs.BadRequest("invalid signing envelope"))
		return true
	}
	if selected {
		if !signSLHProofV1IfSelected(w, r) {
			render.Error(w, r, errs.BadRequest("proof unavailable"))
		}
		return true
	}
	var body SignRequest
	var raw, population json.RawMessage
	var encoded string
	r.Body = http.MaxBytesReader(w, r.Body, config.MaxConfigurationFileSize)
	if readSignEnvelope(r.Body, &body, &encoded, &raw, &population) != nil || body.OTT == "" {
		render.Error(w, r, errs.BadRequest("invalid signing envelope"))
		return true
	}
	csr, err := routedCSR(encoded)
	if err != nil {
		render.Error(w, r, err)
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
	var group []string
	if population != nil {
		var name string
		if json.Unmarshal(population, &name) != nil || !registry.ValidGroupName(name) {
			render.Error(w, r, errs.BadRequest("invalid certificate population"))
			return true
		}
		group = []string{name}
	}
	chain, id, err := a.SignRoutedWithPopulation(r.Context(), csr, opts, body.OTT, selector, group)
	if err != nil {
		writeRoutedError(w, r, id, err)
		return true
	}
	writeRoutedResponse(w, r, a, chain, id.String())
	return true
}

// Only an authenticated request that reached reservation can have an ID
// here. This opaque reference is not a read credential or a retry token.
func writeRoutedError(w http.ResponseWriter, r *http.Request, id uuid.UUID, err error) {
	if id == uuid.Nil {
		if errors.Is(err, authority.ErrRevisionRequired) {
			err = errs.ForbiddenErr(err, "issuer assignment refused")
		}
		render.Error(w, r, err)
		return
	}
	render.JSONStatus(w, r, struct {
		Status     int    `json:"status"`
		Message    string `json:"message"`
		IssuanceID string `json:"issuanceId"`
	}{
		Status:     http.StatusServiceUnavailable,
		Message:    "Issuance outcome requires reconciliation. Do not resubmit.",
		IssuanceID: id.String(),
	}, http.StatusServiceUnavailable)
}

func writeRoutedResponse(w http.ResponseWriter, r *http.Request, a *authority.Authority, chain []*x509.Certificate, id string) {
	pem := certChainToPEM(chain)
	render.JSONStatus(w, r, &SignResponse{
		ServerPEM:    pem[0],
		CaPEM:        pem[1],
		CertChainPEM: pem,
		TLSOptions:   a.GetTLSOptions(),
		IssuanceID:   id,
	}, http.StatusCreated)
}

// The authority verifies the exact DER with the subject-specific parser.
// Do not let pem.Decode skip a malformed first object or ignore a second.
func routedCSR(encoded string) (*x509.CertificateRequest, error) {
	raw := bytes.TrimSpace([]byte(encoded))
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(rest) != 0 ||
		len(block.Bytes) == 0 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, errs.BadRequest("invalid CSR envelope")
	}
	return &x509.CertificateRequest{Raw: block.Bytes}, nil
}
