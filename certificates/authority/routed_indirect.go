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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Internal protocols have no authenticated generation selector. Only a
// fixed binding is eligible. The absence of a signed CSR digest in the
// selection also prevents the store from resolving a selectable default.
func (a *Authority) signIndirect(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, options []provisioner.SignOption) ([]*x509.Certificate, error) {
	chain, _, err := a.signIndirectResult(ctx, csr, opts, options)
	return chain, err
}

func (a *Authority) signIndirectResult(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, options []provisioner.SignOption) ([]*x509.Certificate, uuid.UUID, error) {
	b, ok := mandate.Lookup(ctx, csr)
	if !ok || a.mtcRole || !a.activeX509Provisioner(b.Provider) {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	var selected provisioner.Interface
	for _, o := range options {
		if p, ok := o.(provisioner.Interface); ok {
			if selected != nil || p != b.Provider {
				return nil, uuid.Nil, ErrRevisionRequired
			}
			selected = p
		}
	}
	if selected == nil {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	request, err := casapi.ParseSignatureRequest(csr.Raw, issuerDERLimits)
	if err != nil {
		return nil, uuid.Nil, errs.BadRequest("invalid signed request")
	}
	parsed, err := request.SignatureProjection()
	if err != nil {
		return nil, uuid.Nil, errs.BadRequest("invalid signed request")
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	req := registry.Selection{Protocol: registry.Native, Provisioner: selected.GetID(), CSRHash: b.CSR}
	req.Principal, err = nativeDigest("adapter-principal", b.Source, req.Provisioner, parsed.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, uuid.Nil, err
	}
	if b.Principal != ([32]byte{}) {
		req.Principal = b.Principal
	} else {
		plan, err := snap.lists.store.LoadProposal(snap.revision.Candidate)
		if err != nil {
			return nil, uuid.Nil, err
		}
		binding, err := plan.ResolveBinding(req.Protocol, req.Provisioner, req.Principal)
		if err != nil || len(binding.Principals) != 0 {
			return nil, uuid.Nil, ErrRevisionRequired
		}
	}
	req.Intent, err = nativeDigest("adapter-intent", b.Source, req.Provisioner, b.Proof)
	if err != nil {
		return nil, uuid.Nil, err
	}
	req.RequestHash, err = nativeDigest("adapter-request", req.Principal, req.Intent, req.CSRHash, opts.NotBefore, opts.NotAfter, opts.TemplateData)
	if err != nil {
		return nil, uuid.Nil, err
	}
	route, err := snap.selectNative(ctx, req, opts)
	if err != nil || route.assignment.Path.Generation == uuid.Nil {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	route.request = request
	return a.issueRouted(ctx, route, req, parsed, selected, opts, options)
}

func projectRoutedProofChain(chain []*x509.Certificate) ([]casapi.X509Certificate, error) {
	if len(chain) < 2 || len(chain) > composite.MaxTransportCertificates {
		return nil, casapi.ErrX509Variant
	}
	out := make([]casapi.X509Certificate, len(chain))
	for i, c := range chain {
		if c == nil {
			return nil, casapi.ErrX509Variant
		}
		var member casapi.X509Certificate
		var err error
		if i == 0 {
			member, err = projectRoutedProofLeaf(c)
		} else {
			member, err = casapi.ParseSigningChainMember(c.Raw, issuerDERLimits)
		}
		if err != nil {
			return nil, err
		}
		out[i] = member
	}
	return out, nil
}

// The issued certificate is not required to be a CA. Preserve its exact DER
// and signature/subject variants; the remaining members still require CA usage.
func projectRoutedProofLeaf(c *x509.Certificate) (casapi.X509Certificate, error) {
	_, keyErr := composite.ParseSubjectPublicKeyInfo(c.RawSubjectPublicKeyInfo, issuerDERLimits)
	pairKey := keyErr == nil
	pairSignature := composite.HasRFC10073CertificateSignature(c.Raw)
	switch {
	case pairKey && pairSignature:
		return casapi.ParseCompositeChainMember(c.Raw, issuerDERLimits)
	case pairKey || pairSignature:
		return casapi.ParseMixedCertificate(c.Raw, issuerDERLimits)
	case c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm:
		return casapi.ParseSLHCertificate(c.Raw, issuerDERLimits)
	default:
		return casapi.ParseClassicCertificate(c.Raw)
	}
}
