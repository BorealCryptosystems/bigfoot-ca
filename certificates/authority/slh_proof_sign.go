// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/mandate"
)

// The grant is private to the authority and accompanies only the request
// verified and reserved by SignWithSLHProofV1, never a bearer token.
type verifiedSLHSignProvider struct {
	provider *provisioner.X5C
}

type slhProofV1SignApplication struct {
	CSR          string                   `json:"csr"`
	Subject      string                   `json:"subject"`
	SANs         []string                 `json:"sans,omitempty"`
	NotBefore    provisioner.TimeDuration `json:"notBefore,omitempty"`
	NotAfter     provisioner.TimeDuration `json:"notAfter,omitempty"`
	TemplateData json.RawMessage          `json:"templateData,omitempty"`
	Confirmation *struct {
		Fingerprint string `json:"x5rt#S256"`
	} `json:"cnf,omitempty"`
	Step *struct {
		RA *provisioner.RAInfo `json:"ra,omitempty"`
	} `json:"step,omitempty"`
}

// SignWithSLHProofV1 authorizes a signed CSR under the current X5C
// provisioner policy after a versioned proof from its certified key. The
// proof's request bytes, certificate path, replay state and authorization
// are checked before issuance; proof material is never logged.
func (a *Authority) SignWithSLHProofV1(ctx context.Context,
	input SLHProofV1RenewRequest,
) ([]casapi.X509Certificate, error) {
	chain, _, err := a.SignWithSLHProofV1Result(ctx, input)
	return chain, err
}

// SignWithSLHProofV1Result also returns the managed issuance reference once
// reserved, including on a later error. The reference grants no permission to
// repeat or read the operation. Unmanaged issuance and pre-reservation refusals
// return uuid.Nil. The caller owns the returned certificate representations.
func (a *Authority) SignWithSLHProofV1Result(ctx context.Context,
	input SLHProofV1RenewRequest,
) ([]casapi.X509Certificate, uuid.UUID, error) {
	if a != nil && a.mtcRole {
		return nil, uuid.Nil, errs.Forbidden("classical signing is unavailable in an MTC authority")
	}
	if a == nil || a.config == nil {
		return nil, uuid.Nil, errs.Unauthorized("X5C proof signing is unavailable")
	}
	policy := a.config.EffectiveSLHProofPolicy()
	application, request, tokenData, err := a.parseSLHProofV1SignApplicationGuarded(ctx,
		input.Request, policy)
	if err != nil {
		return nil, uuid.Nil, err
	}
	verified, err := a.verifySLHProofV1X5C(ctx, input, "sign", "x509.sign")
	if err != nil {
		return nil, uuid.Nil, err
	}
	data := provisioner.X5CVerifiedSignData{
		Leaf: verified.leaf, Subject: application.Subject,
		SANs: application.SANs, TokenData: tokenData,
	}
	if application.Confirmation != nil {
		data.ConfirmationFingerprint = application.Confirmation.Fingerprint
	}
	if application.Step != nil {
		data.RA = application.Step.RA
	}
	options, err := verified.provisioner.AuthorizeSignWithVerifiedCertificate(ctx, data)
	if err != nil {
		return nil, uuid.Nil, err
	}
	if err := a.reserveSLHProofV1X5C(ctx, input, verified); err != nil {
		return nil, uuid.Nil, err
	}
	signOptions := provisioner.SignOptions{
		NotBefore:    application.NotBefore,
		NotAfter:     application.NotAfter,
		TemplateData: application.TemplateData,
	}
	if a.UsesIssuerRuntime() {
		ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
		ctx = mandate.Bind(ctx, mandate.X5CProof, request.RawDER(), input.Proof, options)
		principal, err := nativeDigest("x5c-principal", verified.provisioner.GetID(), sha256.Sum256(verified.leaf.RawSubjectPublicKeyInfo))
		if err != nil {
			return nil, uuid.Nil, err
		}
		ctx = mandate.WithPrincipal(ctx, principal)
		chain, id, err := a.signIndirectResult(ctx, &x509.CertificateRequest{Raw: request.RawDER()}, signOptions, options)
		if err != nil {
			return nil, id, err
		}
		projected, err := projectRoutedProofChain(chain)
		return projected, id, err
	}
	if _, compositeIssuer := a.CompositeX509Profile(); compositeIssuer {
		options = append(options, verifiedSLHSignProvider{provider: verified.provisioner})
		chain, err := a.SignCompositeWithContext(ctx, request, signOptions, options...)
		return chain, uuid.Nil, err
	}
	if _, err := request.SLH(); err == nil {
		options = append(options, verifiedSLHSignProvider{provider: verified.provisioner})
		chain, err := a.SignSLHWithContext(ctx, request, signOptions, options...)
		return chain, uuid.Nil, err
	}
	classic, err := request.Classic()
	if err != nil || classic == nil {
		return nil, uuid.Nil, errs.BadRequest("invalid X5C proof CSR")
	}
	if _, slhIssuer := a.SLHX509Profile(); slhIssuer {
		chain, err := a.SignSLHWithContext(ctx, request, signOptions, options...)
		return chain, uuid.Nil, err
	}
	chain, err := a.SignWithContext(ctx, classic, signOptions, options...)
	if err != nil {
		return nil, uuid.Nil, err
	}
	projected, err := projectClassicSLHProofChain(chain)
	return projected, uuid.Nil, err
}

func (a *Authority) parseSLHProofV1SignApplicationGuarded(ctx context.Context,
	raw json.RawMessage, policy config.SLHProofPolicy,
) (slhProofV1SignApplication, casapi.X509Request, map[string]any, error) {
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return slhProofV1SignApplication{}, casapi.X509Request{}, nil, err
	}
	defer release()
	return parseSLHProofV1SignApplication(raw, policy)
}

func parseSLHProofV1SignApplication(raw json.RawMessage,
	policy config.SLHProofPolicy,
) (slhProofV1SignApplication, casapi.X509Request, map[string]any, error) {
	invalid := errs.BadRequest("invalid X5C proof sign request")
	if len(raw) == 0 || int64(len(raw)) > policy.BodyBytes ||
		policy.ApplicationBytes <= 0 {
		return slhProofV1SignApplication{}, casapi.X509Request{}, nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var application slhProofV1SignApplication
	if err := decoder.Decode(&application); err != nil ||
		decoder.Decode(new(any)) != io.EOF ||
		application.CSR == "" || application.Subject == "" ||
		int64(len(application.TemplateData)) > policy.ApplicationBytes {
		return slhProofV1SignApplication{}, casapi.X509Request{}, nil, invalid
	}
	request, err := parseSLHProofV1CSRPEM(application.CSR, policy)
	if err != nil {
		return slhProofV1SignApplication{}, casapi.X509Request{}, nil, err
	}
	for _, value := range application.SANs {
		if value == "" {
			return slhProofV1SignApplication{}, casapi.X509Request{}, nil, invalid
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil || claims == nil {
		return slhProofV1SignApplication{}, casapi.X509Request{}, nil, invalid
	}
	return application, request, claims, nil
}

func projectClassicSLHProofChain(chain []*x509.Certificate,
) ([]casapi.X509Certificate, error) {
	if len(chain) == 0 {
		return nil, errs.InternalServer("X5C signing returned no certificate")
	}
	result := make([]casapi.X509Certificate, 0, len(chain))
	for _, item := range chain {
		if item == nil {
			return nil, errs.InternalServer("X5C signing returned an empty certificate")
		}
		parsed, err := casapi.ParseClassicCertificate(item.Raw)
		if err != nil {
			return nil, errs.InternalServer("X5C signing returned an invalid certificate")
		}
		result = append(result, parsed)
	}
	return result, nil
}
