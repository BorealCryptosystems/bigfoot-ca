// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// RekeySLHWithProofV1 verifies the old certificate proof and a new signed
// PKCS#10 request before replacing the subject key. Request bytes are the
// exact bytes bound by the proof; all slices remain owned by the caller.
func (a *Authority) RekeySLHWithProofV1(ctx context.Context,
	input SLHProofV1RenewRequest,
) ([]casapi.X509Certificate, error) {
	if a != nil && a.mtcRole {
		return nil, errs.Forbidden("classical rekey is unavailable in an MTC authority")
	}
	if a == nil || a.config == nil {
		return nil, errs.Unauthorized("SLH proof rekey is unavailable")
	}
	replacement, err := a.parseSLHProofV1RekeyRequestGuarded(ctx, input.Request,
		a.config.EffectiveSLHProofPolicy())
	if err != nil {
		return nil, err
	}
	authorized, err := a.authorizeSLHProofV1(ctx, input, "rekey", "x509.rekey")
	if err != nil {
		return nil, err
	}
	chain, issuedBy, err := a.renewSLH(ctx, authorized.certificate,
		&replacement, authorized.issuerDER)
	var projected []*x509.Certificate
	if err == nil {
		projected, err = projectSLHChain(chain)
	}
	a.meter.X509Rekeyed(projected, issuedBy, err)
	return chain, err
}

func (a *Authority) parseSLHProofV1RekeyRequestGuarded(ctx context.Context,
	raw json.RawMessage, policy config.SLHProofPolicy,
) (casapi.X509Request, error) {
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return casapi.X509Request{}, err
	}
	defer release()
	return parseSLHProofV1RekeyRequest(raw, policy)
}

func parseSLHProofV1RekeyRequest(raw json.RawMessage,
	policy config.SLHProofPolicy,
) (casapi.X509Request, error) {
	invalid := errs.BadRequest("invalid SLH proof replacement CSR")
	if len(raw) == 0 || int64(len(raw)) > policy.BodyBytes ||
		policy.CSRDERBytes <= 0 || policy.CSRDERBytes > math.MaxInt {
		return casapi.X509Request{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') || !decoder.More() {
		return casapi.X509Request{}, invalid
	}
	field, err := decoder.Token()
	if err != nil || field != "csr" {
		return casapi.X509Request{}, invalid
	}
	var encoded string
	if err := decoder.Decode(&encoded); err != nil || decoder.More() {
		return casapi.X509Request{}, invalid
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return casapi.X509Request{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return casapi.X509Request{}, invalid
	}
	return parseSLHProofV1CSRPEM(encoded, policy)
}

func parseSLHProofV1CSRPEM(encoded string,
	policy config.SLHProofPolicy,
) (casapi.X509Request, error) {
	invalid := errs.BadRequest("invalid SLH proof CSR")
	if policy.CSRDERBytes <= 0 || policy.CSRDERBytes > math.MaxInt ||
		int64(len(encoded)) > policy.BodyBytes {
		return casapi.X509Request{}, invalid
	}
	block, trailing := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 ||
		len(block.Bytes) == 0 || int64(len(block.Bytes)) > policy.CSRDERBytes {
		return casapi.X509Request{}, invalid
	}
	limits := composite.DERLimits{
		MaxBytes:    int(policy.CSRDERBytes),
		MaxDepth:    32,
		MaxElements: 10000,
	}
	if request, err := casapi.ParseSLHRequest(block.Bytes, limits); err == nil {
		return request, nil
	}
	if request, err := casapi.ParseClassicRequest(block.Bytes); err == nil {
		return request, nil
	}
	return casapi.X509Request{}, invalid
}
