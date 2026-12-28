// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type slhSigningAuthority interface {
	SLHX509Profile() (string, bool)
	MaxSLHRequestBytes() int64
	SignSLHWithContext(context.Context, casapi.X509Request,
		provisioner.SignOptions, ...provisioner.SignOption) ([]casapi.X509Certificate, error)
}

func signSLHIfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	signer, ok := a.(slhSigningAuthority)
	if !ok {
		return false
	}
	if _, selected := signer.SLHX509Profile(); !selected &&
		!slhCSRRequestProbe(r, signer.MaxSLHRequestBytes()) {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, signer.MaxSLHRequestBytes())
	var body SignRequest
	var rawCSR string
	if err := readSignRequest(r.Body, &body, &rawCSR); err != nil {
		render.Error(w, r, errs.BadRequestErr(err, "error reading SLH sign request"))
		return true
	}
	if body.OTT == "" {
		render.Error(w, r, errs.BadRequest("missing ott"))
		return true
	}
	block, trailing := pem.Decode([]byte(rawCSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 {
		render.Error(w, r, errs.BadRequest("invalid csr PEM"))
		return true
	}
	limits := composite.DERLimits{
		MaxBytes: config.MaxConfigurationFileSize,
		MaxDepth: 32, MaxElements: 10000,
	}
	request, err := casapi.ParseNativeOrSLHRequest(block.Bytes, limits)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH or classical csr"))
		return true
	}
	if _, slhSubjectErr := request.SLH(); slhSubjectErr == nil &&
		legacyX5CHeaderPresent(body.OTT, signer.MaxSLHRequestBytes()) {
		if current, ok := a.(interface{ GetConfig() *config.Config }); ok &&
			current.GetConfig() != nil && current.GetConfig().SLHProofActive() {
			render.Error(w, r, errs.Unauthorized("SLH X5C routes require proof v1"))
			return true
		}
	}
	logOtt(w, body.OTT)
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.SignMethod)
	signOptions, err := a.Authorize(ctx, body.OTT)
	if err != nil {
		render.Error(w, r, errs.UnauthorizedErr(err))
		return true
	}
	chain, err := signer.SignSLHWithContext(ctx, request, provisioner.SignOptions{
		NotBefore: body.NotBefore, NotAfter: body.NotAfter,
		TemplateData: body.TemplateData,
	}, signOptions...)
	if err != nil {
		render.Error(w, r, errs.ForbiddenErr(err, "error signing SLH certificate"))
		return true
	}
	writeSLHSignResponse(w, r, a, chain)
	return true
}

// legacyX5CHeaderPresent classifies the bounded old token without treating
// its header as authenticated. The owning authorization path still verifies
// any token that is not refused by the SLH v1 migration gate.
func legacyX5CHeaderPresent(token string, maxBytes int64) bool {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 || maxBytes <= 0 || int64(dot) > maxBytes {
		return false
	}
	protected, err := base64.RawURLEncoding.Strict().DecodeString(token[:dot])
	if err != nil {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(protected, &fields) != nil {
		return false
	}
	_, found := fields["x5cInsecure"]
	return found
}

// slhCSRRequestProbe selects only a verified RFC 9909 CSR. It restores the
// exact bytes to the inherited handler when no SLH CSR was recognized. The
// owning handler still reparses the complete request and authorizes the OTT.
func slhCSRRequestProbe(r *http.Request, limit int64) bool {
	if r == nil || r.Body == nil || limit <= 0 {
		return false
	}
	original := r.Body
	probeLimit := limit
	if probeLimit < math.MaxInt64 {
		probeLimit++
	}
	prefix, readErr := io.ReadAll(io.LimitReader(original, probeLimit))
	r.Body = struct {
		io.Reader
		io.Closer
	}{Reader: io.MultiReader(bytes.NewReader(prefix), original), Closer: original}
	if readErr != nil || int64(len(prefix)) > limit {
		return false
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if json.Unmarshal(prefix, &body) != nil {
		return false
	}
	block, trailing := pem.Decode([]byte(body.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 {
		return false
	}
	limits := composite.DERLimits{
		MaxBytes: config.MaxConfigurationFileSize,
		MaxDepth: 32, MaxElements: 10000,
	}
	_, err := casapi.ParseSLHRequest(block.Bytes, limits)
	return err == nil
}

func writeSLHSignResponse(w http.ResponseWriter, r *http.Request,
	a Authority, chain []casapi.X509Certificate,
) {
	writeSLHSignResponseWithReference(w, r, a, chain, uuid.Nil)
}

func writeSLHSignResponseWithReference(w http.ResponseWriter, r *http.Request,
	a Authority, chain []casapi.X509Certificate, id uuid.UUID,
) {
	if len(chain) == 0 {
		writeRoutedError(w, r, id, errs.InternalServer("SLH CA response is empty"))
		return
	}
	projections := make([]*x509.Certificate, 0, len(chain))
	for _, item := range chain {
		certificate, err := x509.ParseCertificate(item.RawDER())
		if err != nil {
			writeRoutedError(w, r, id, errs.InternalServerErr(err))
			return
		}
		projections = append(projections, certificate)
	}
	if issued, err := chain[0].SLH(); err == nil {
		public, parseErr := issued.SubjectPublicKey()
		if parseErr != nil {
			writeRoutedError(w, r, id, errs.InternalServerErr(parseErr))
			return
		}
		projections[0].PublicKey = public
	} else if issued, err := chain[0].Mixed(); err == nil && issued.PublicKey != nil && bytes.Equal(issued.Raw, projections[0].Raw) {
		projections[0] = issued
	} else if issued, err := chain[0].Classic(); err == nil {
		if issued.PublicKey == nil ||
			!bytes.Equal(issued.Raw, projections[0].Raw) {
			writeRoutedError(w, r, id, errs.InternalServer("classical renewal certificate is invalid"))
			return
		}
	} else {
		writeRoutedError(w, r, id, errs.InternalServer("SLH renewal certificate variant is invalid"))
		return
	}
	encoded := certChainToPEM(projections)
	var issuer Certificate
	if len(encoded) > 1 {
		issuer = encoded[1]
	}
	reference := ""
	if id != uuid.Nil {
		reference = id.String()
	}
	LogCertificate(w, projections[0])
	render.JSONStatus(w, r, &SignResponse{
		ServerPEM: encoded[0], CaPEM: issuer,
		IssuanceID:   reference,
		CertChainPEM: encoded, TLSOptions: a.GetTLSOptions(),
	}, http.StatusCreated)
}
