// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/mandate"
	"github.com/google/uuid"
)

// Internal protocols have no authenticated generation selector. Only a
// fixed binding is eligible. The absence of a signed CSR digest in the
// selection also prevents the store from resolving a selectable default.
func (a *Authority) signIndirect(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, options []provisioner.SignOption) ([]*x509.Certificate, error) {
	b, ok := mandate.Lookup(ctx, csr)
	if !ok || a.mtcRole || !a.activeX509Provisioner(b.Provider) {
		return nil, ErrRevisionRequired
	}
	var selected provisioner.Interface
	for _, o := range options {
		if p, ok := o.(provisioner.Interface); ok {
			if selected != nil || p != b.Provider {
				return nil, ErrRevisionRequired
			}
			selected = p
		}
	}
	if selected == nil {
		return nil, ErrRevisionRequired
	}
	request, err := casapi.ParseSignatureRequest(csr.Raw, issuerDERLimits)
	if err != nil {
		return nil, errs.BadRequest("invalid signed request")
	}
	parsed, err := request.SignatureProjection()
	if err != nil {
		return nil, errs.BadRequest("invalid signed request")
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, ErrRevisionRequired
	}
	req := registry.Selection{Protocol: registry.Native, Provisioner: selected.GetID(), CSRHash: b.CSR}
	req.Principal, err = nativeDigest("adapter-principal", b.Source, req.Provisioner, parsed.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	req.Intent, err = nativeDigest("adapter-intent", b.Source, req.Provisioner, b.Proof)
	if err != nil {
		return nil, err
	}
	req.RequestHash, err = nativeDigest("adapter-request", req.Principal, req.Intent, req.CSRHash, opts.NotBefore, opts.NotAfter, opts.TemplateData)
	if err != nil {
		return nil, err
	}
	route, err := snap.selectNative(ctx, req, opts)
	if err != nil || route.assignment.Path.Generation == uuid.Nil {
		return nil, ErrRevisionRequired
	}
	route.request = request
	chain, _, err := a.issueRouted(ctx, route, req, parsed, selected, opts, options)
	return chain, err
}

func projectRoutedProofChain(chain []*x509.Certificate) ([]casapi.X509Certificate, error) {
	out := make([]casapi.X509Certificate, len(chain))
	for i, c := range chain {
		member, err := casapi.ParseSigningChainMember(c.Raw, issuerDERLimits)
		if err != nil {
			return nil, err
		}
		out[i] = member
	}
	return out, nil
}
