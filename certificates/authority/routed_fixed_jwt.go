// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/google/uuid"
)

// authenticatedJWTPrincipal is called only after the same token has passed the
// provisioner's signature, audience, issuer and claims checks. It never uses
// the requested subject key or a caller-selected population as identity.
func authenticatedJWTPrincipal(p provisioner.Interface, token string) (registry.Digest, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return registry.Digest{}, registry.ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return registry.Digest{}, registry.ErrInvalid
	}
	claims, err := signedObject(raw)
	if err != nil {
		return registry.Digest{}, err
	}
	var issuer, subject string
	if json.Unmarshal(claims["iss"], &issuer) != nil || issuer == "" ||
		json.Unmarshal(claims["sub"], &subject) != nil || subject == "" {
		return registry.Digest{}, registry.ErrInvalid
	}
	if p.GetType() == provisioner.TypeX5C {
		header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
		if err != nil {
			return registry.Digest{}, registry.ErrInvalid
		}
		fields, err := signedObject(header)
		var chain []string
		if err != nil || json.Unmarshal(fields["x5c"], &chain) != nil || len(chain) == 0 {
			return registry.Digest{}, registry.ErrInvalid
		}
		der, err := base64.StdEncoding.Strict().DecodeString(chain[0])
		if err != nil {
			return registry.Digest{}, registry.ErrInvalid
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return registry.Digest{}, registry.ErrInvalid
		}
		return nativeDigest("x5c-principal", p.GetID(), sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	}
	return nativeDigest("jwt-principal", p.GetType(), p.GetID(), issuer, subject)
}

func (a *Authority) signRoutedFixedJWT(ctx context.Context, p provisioner.Interface, request casapi.X509Request,
	csr *x509.CertificateRequest, opts provisioner.SignOptions, token string, selector []string,
) ([]*x509.Certificate, uuid.UUID, error) {
	if len(selector) != 0 || validateFixedX5CClaims(token) != nil {
		return nil, uuid.Nil, errs.Forbidden("credential requires a fixed issuer binding")
	}
	if _, err := request.Classic(); err != nil {
		return nil, uuid.Nil, errs.Forbidden("subject requires a dedicated proof")
	}
	options, err := p.AuthorizeSign(ctx, token)
	if err != nil {
		return nil, uuid.Nil, errs.Unauthorized("invalid signing credential")
	}
	principal, err := authenticatedJWTPrincipal(p, token)
	if err != nil {
		return nil, uuid.Nil, errs.Unauthorized("invalid authenticated identity")
	}
	req := registry.Selection{Protocol: registry.Native, Provisioner: p.GetID(), Principal: principal, CSRHash: sha256.Sum256(csr.Raw)}
	credential := sha256.Sum256([]byte(token))
	req.RequestHash, err = nativeDigest("fixed-jwt-request", principal, req.CSRHash, opts.NotBefore, opts.NotAfter, opts.TemplateData)
	if err != nil {
		return nil, uuid.Nil, err
	}
	// Service-account tokens are reusable credentials. The registry still
	// consumes each exact request once; a new CSR is an independent request.
	req.Intent, err = nativeDigest("fixed-jwt-intent", p.GetID(), credential, req.RequestHash)
	if err != nil {
		return nil, uuid.Nil, err
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	route, err := snap.selectNative(ctx, req, opts)
	if err != nil {
		return nil, uuid.Nil, errs.Forbidden("issuer assignment refused")
	}
	if p.GetType() != provisioner.TypeK8sSA {
		id, err := p.GetTokenID(token)
		if err != nil {
			return nil, uuid.Nil, errs.Unauthorized("invalid signing credential")
		}
		if id == "" {
			id = hex.EncodeToString(credential[:])
		}
		if err := a.useVerifiedTokenID("consumed", id); err != nil {
			return nil, uuid.Nil, errs.Unauthorized("one-time authorization unavailable")
		}
	}
	route.request = request
	return a.issueRouted(ctx, route, req, csr, p, opts, options)
}
