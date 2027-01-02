// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"math/big"
	"sync/atomic"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// RABinding is internal journal evidence. The v1 wire contract identifies
// the issuer by certificate hash, not by a client-selectable generation.
type RABinding struct {
	Assignment                      registry.Assignment
	Intent, Principal, Request, CSR registry.Digest
}

type raPreparation struct {
	route   nativeRoute
	issuer  [32]byte
	binding atomic.Pointer[RABinding]
}

// PrepareRAIssuer takes a snapshot without allocating an operation. Historical
// revocation resolves the original path, even after a change of active issuer.
func (a *Authority) PrepareRAIssuer(origin *RABinding) (*PreparedPreauthorizedSign, error) {
	if a == nil || a.config == nil || a.config.RAOperations == nil || a.mtcRole {
		return nil, registry.ErrInvalid
	}
	if !a.UsesIssuerRuntime() {
		if origin != nil {
			return nil, ErrRevisionRequired
		}
		return a.PreparePreauthorizedSign()
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, ErrRevisionRequired
	}
	s := snap.lists.store
	if s.AuthorityID().String() != a.config.AuthorityConfig.AuthorityID {
		return nil, registry.ErrConflict
	}
	q, err := s.LoadProposal(snap.revision.Candidate)
	if err != nil {
		return nil, err
	}
	as := registry.Assignment{Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: snap.revision, Policy: q.Policy}
	if origin != nil {
		as = origin.Assignment
		if !as.Valid() || as.Authority != s.AuthorityID() || as.Epoch != s.Epoch() {
			return nil, registry.ErrConflict
		}
		q, err = s.LoadProposal(as.Revision.Candidate)
		if err != nil || q.Policy != as.Policy {
			return nil, registry.ErrConflict
		}
	}
	var fixed uuid.UUID
	for _, v := range q.Spec.Bindings {
		if v.Protocol == registry.RA && v.Provisioner == a.config.RAOperations.Provisioner {
			fixed = v.Fixed
			if origin == nil {
				as.Population = v.Population
				if as.Population == "all" {
					as.Population = ""
				}
			}
		}
	}
	if fixed == uuid.Nil {
		return nil, registry.ErrConflict
	}
	for _, v := range q.Spec.Issuers {
		if v.Path.Generation == fixed {
			if origin != nil && as.Path != v.Path {
				return nil, registry.ErrConflict
			}
			as.Path = v.Path
		}
	}
	if !as.Valid() {
		return nil, registry.ErrConflict
	}
	route, err := snap.nativeRoute(q, as)
	if err != nil || route.profile != "classic" {
		return nil, registry.ErrConflict
	}
	chain, err := s.LoadPath(as.Path)
	if err != nil || len(chain.DER) == 0 || len(chain.DER) > 16 {
		return nil, registry.ErrConflict
	}
	for _, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !classicRAKey(cert.PublicKey) {
			return nil, registry.ErrConflict
		}
	}
	route.ra = true
	return &PreparedPreauthorizedSign{authority: a, ra: &raPreparation{
		route: *route, issuer: sha256.Sum256(chain.DER[len(chain.DER)-1]),
	}}, nil
}

func classicRAKey(public crypto.PublicKey) bool {
	name, err := provisioner.SignatureSubjectName(public)
	return err == nil && (name == "RSA" || name == "ECDSA" || name == "Ed25519")
}

func (a *Authority) authorizeRoutedSubject(route *nativeRoute, profile string, key crypto.PublicKey, p provisioner.Interface) error {
	if route == nil || !route.ra {
		return a.authorizeSignatureSubject(profile, key, p)
	}
	if profile != "classic" || !classicRAKey(key) || !a.activeRAIssuance(provisioner.AuthenticatedProvisioner(p), true, provisioner.IssueX509) {
		return registry.ErrConflict
	}
	return nil
}

// BindRA fixes a verified mandate to the prepared generation. It runs after
// mTLS and JWS authentication. A prior operation never changes its issuer.
func (p *PreparedPreauthorizedSign) BindRA(ctx context.Context, intent, principal, request, csr registry.Digest) (*RABinding, error) {
	if p == nil || p.ra == nil || p.ra.binding.Load() != nil || csr == (registry.Digest{}) {
		return nil, registry.ErrInvalid
	}
	r := p.ra.route
	x := r.snap.lists
	b := RABinding{Intent: intent, Principal: principal, Request: request, CSR: csr, Assignment: r.assignment}
	selection := b.selection(p.authority.config.RAOperations.Provisioner)
	expected, err := x.store.PreviewIssuer(r.snap.revision, selection)
	if err != nil {
		return nil, err
	}
	// The authenticated RA principal becomes known at binding. The fixed
	// generation, path and historical authorization must remain unchanged.
	prepared := r.assignment
	prepared.Group, prepared.GroupRevision = expected.Group, expected.GroupRevision
	if prepared != expected {
		return nil, registry.ErrConflict
	}
	as, err := x.guard.AssignIssuer(ctx, x.store, r.snap.revision, selection)
	if err != nil || as != expected {
		return nil, registry.ErrConflict
	}
	b.Assignment = as
	pinned := b
	if !p.ra.binding.CompareAndSwap(nil, &pinned) {
		return nil, registry.ErrConflict
	}
	return &b, nil
}

func (b RABinding) selection(name string) registry.Selection {
	return registry.Selection{Protocol: registry.RA, Provisioner: name, Intent: b.Intent, Principal: b.Principal, RequestHash: b.Request, CSRHash: b.CSR, SignedCSRHash: b.CSR}
}

func (p *PreparedPreauthorizedSign) signRA(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, cb PreauthorizedSignCallbacks, extra []provisioner.SignOption) ([]*x509.Certificate, error) {
	prepared := p.ra
	b := prepared.binding.Load()
	if ctx == nil || ctx.Err() != nil || b == nil || cb.BeforeSign == nil || cb.AfterSign == nil || cb.CheckSize == nil || cb.IssuerFingerprint != prepared.issuer || cb.CSRHash != b.CSR || sha256.Sum256(csr.Raw) != b.CSR {
		return nil, registry.ErrInvalid
	}
	serial, ok := new(big.Int).SetString(cb.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 || serial.String() != cb.Serial {
		return nil, registry.ErrInvalid
	}
	a := p.authority
	route := prepared.route
	route.assignment = b.Assignment
	request, err := casapi.ParseSignatureRequest(bytes.Clone(csr.Raw), issuerDERLimits)
	if err != nil {
		return nil, err
	}
	route.request = request
	callback := func(leaf *x509.Certificate, prov provisioner.Interface, _ *casapi.ProvisionerInfo) ([]*x509.Certificate, error) {
		if !a.activeRAIssuance(prov, true, provisioner.IssueX509) || leaf.SerialNumber != nil && leaf.SerialNumber.Cmp(serial) != 0 {
			return nil, registry.ErrConflict
		}
		leaf.SerialNumber = serial
		metadata, err := preauthorizedCertificateData(prov)
		if err != nil {
			return nil, err
		}
		auth, err := route.authorize(b.selection(prov.GetID()), csr, leaf)
		if err != nil {
			return nil, err
		}
		auth.Original.Protocol = registry.RA
		x := route.snap.lists
		result, err := x.signers.IssueRA(ctx, x.guard, x.store, route.snap.revision, auth, csr.Raw, leaf, func(ctx context.Context, maxLeaf, maxTotal int) error {
			if err := cb.CheckSize(maxLeaf, maxTotal); err != nil {
				return err
			}
			return cb.BeforeSign(ctx)
		})
		if err != nil {
			return nil, err
		}
		if err := racut.Check(ctx, racut.Issued); err != nil {
			return nil, err
		}
		chain, err := route.chain(result)
		if err != nil {
			return nil, err
		}
		der := make([][]byte, len(chain))
		for i, c := range chain {
			der[i] = c.Raw
		}
		durable, cancel := a.preauthorizedResultContext(ctx)
		defer cancel()
		if err = cb.AfterSign(durable, der, metadata); err != nil {
			return nil, err
		}
		return chain, nil
	}
	chain, prov, err := a.renderX509(ctx, csr, opts, &route, callback, extra...)
	a.meter.X509Signed(chain, prov, err)
	return chain, err
}
