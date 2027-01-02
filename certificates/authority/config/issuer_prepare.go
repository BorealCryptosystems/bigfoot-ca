// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// WithSelection reuses configured trust and adds only local operator anchor files.
// Each public chain must still resolve to a pinned DER identity.
func (p *IssuerPlan) WithSelection(spec registry.RevisionSpec, anchors []string) (*IssuerPlan, error) {
	if p == nil || registry.ValidateRevisionSpec(spec) != nil {
		return nil, ErrIssuerPlan
	}
	return &IssuerPlan{spec: spec, authority: p.authority, roots: append(append([]string(nil), p.roots...), anchors...)}, nil
}

// PrepareRevision binds this plan to the caller's approved proposal. Spec
// must be unset. Stale metadata fails before providers are opened. Success
// transfers the prepared catalog to the caller, which must close it. The
// digest identifies an inactive candidate. No service pointer is changed.
func (p *IssuerPlan) PrepareRevision(store *registry.Store, proposal registry.Proposal, sources map[registry.Digest]issuers.Source, otherRoles []identity.PublicKey, at time.Time) (*issuers.Catalog, registry.Digest, error) {
	if p == nil || store == nil || proposal.Spec.Issuers != nil || proposal.Spec.Bindings != nil || proposal.Spec.MaxPopulationPrincipals != 0 ||
		p.authority != uuid.Nil && p.authority != proposal.Authority {
		return nil, registry.Digest{}, ErrIssuerPlan
	}
	proposal.Spec = p.Spec()
	if err := store.CheckRevisionBase(proposal); err != nil {
		return nil, registry.Digest{}, err
	}
	catalog, err := p.Prepare(store, sources, otherRoles, at)
	if err != nil {
		return nil, registry.Digest{}, err
	}
	ref, err := store.PrepareRevision(proposal, at)
	if err != nil {
		return nil, registry.Digest{}, errors.Join(err, catalog.Close())
	}
	return catalog, ref, nil
}

// Prepare checks configured trust anchors and source identities, opens
// non-retired signers, proves possession and checks separation of roles.
// otherRoles must be a complete inventory, never nil. No service is enabled.
// The caller retains provider ownership and must close a successful catalog.
func (p *IssuerPlan) Prepare(store *registry.Store, sources map[registry.Digest]issuers.Source, otherRoles []identity.PublicKey, at time.Time) (*issuers.Catalog, error) {
	if p == nil || store == nil || at.IsZero() || otherRoles == nil ||
		p.authority != uuid.Nil && p.authority != store.AuthorityID() ||
		len(otherRoles) > registry.MaxPlanBindings || registry.ValidateRevisionSpec(p.spec) != nil {
		return nil, ErrIssuerPlan
	}
	roots, err := p.trustAnchors()
	if err != nil {
		return nil, err
	}
	// Check every public reference before opening even the first signer.
	for _, v := range p.spec.Issuers {
		if err = p.checkSelection(store, roots, v, sources[v.KeyRef]); err != nil {
			return nil, err
		}
	}
	var handles []*issuers.Handle
	for _, v := range p.spec.Issuers {
		if v.State == decision.Retired {
			continue
		}
		h, err := issuers.Open(store, v.Path, sources[v.KeyRef], at)
		if err != nil {
			for _, handle := range handles {
				if handle.Close() != nil {
					err = errors.Join(err, issuers.ErrClose)
				}
			}
			return nil, err
		}
		handles = append(handles, h)
	}
	if len(handles) == 0 {
		return issuers.NewRetiredCatalog(store, otherRoles)
	}
	return issuers.NewCatalog(handles, otherRoles, registry.MaxPlanIssuers+registry.MaxPlanBindings)
}

func (p *IssuerPlan) checkSelection(store *registry.Store, roots map[registry.Digest]bool, v registry.IssuerSpec, source issuers.Source) error {
	chain, err := store.LoadPath(v.Path)
	if err != nil || len(chain.DER) == 0 || chain.KeyRef != v.KeyRef {
		return ErrIssuerPlan
	}
	if v.State == decision.Retired {
		return nil
	}
	if !roots[sha256.Sum256(chain.DER[0])] || source.Reference() != v.KeyRef || source.Algorithm() != v.Profile {
		return ErrIssuerPlan
	}
	if len(chain.DER) == 1 {
		if v.MaxAgeSeconds != 0 {
			return ErrIssuerPlan
		}
	} else {
		status, _, err := store.ParentStatus(v.Path)
		if err != nil || status.MaxAgeSeconds != v.MaxAgeSeconds {
			return ErrIssuerPlan
		}
	}
	if v.CRLScope != (registry.Digest{}) {
		status, err := store.CRLStatus(v.CRLScope)
		switch {
		case err == registry.ErrMissing && v.ContinuityFrom != uuid.Nil:
			// A partition's new scope is still unregistered. The registry
			// checks the exact receipt and candidate together before saving.
		case err != nil:
			return ErrIssuerPlan
		case status.Policy.Owner.Generation != v.Path.Generation && status.Policy.Owner.Generation != v.ContinuityFrom:
			if v.State != decision.RevocationOnly || store.CheckHistoricalScope(v, status.Policy.Owner) != nil {
				return ErrIssuerPlan
			}
		}
	}
	if single := p.single; single != nil {
		if !source.MatchesSelection(single.key, single.provider, single.token) {
			return ErrIssuerPlan
		}
		// The configured issuing certificate comes first. Omitted ancestors
		// are resolved only through the exact registered path.
		certs, err := issuerCertificates(single.certificate)
		if err != nil || len(certs) > len(chain.DER) {
			return ErrIssuerPlan
		}
		for i, der := range certs {
			if !bytes.Equal(der, chain.DER[len(chain.DER)-1-i]) {
				return ErrIssuerPlan
			}
		}
	}
	return nil
}

func (p *IssuerPlan) trustAnchors() (map[registry.Digest]bool, error) {
	roots := make(map[registry.Digest]bool)
	for _, file := range p.roots {
		certs, err := issuerCertificates(file)
		if err != nil || len(certs) > composite.MaxTransportCertificates-len(roots) {
			return nil, ErrIssuerPlan
		}
		for _, der := range certs {
			digest := sha256.Sum256(der)
			if roots[digest] {
				return nil, ErrIssuerPlan
			}
			roots[digest] = true
		}
	}
	return roots, nil
}

// Read bounded regular files only. Reject PEM headers, skipped blocks,
// private keys, non-certificate data and trailing bytes.
func issuerCertificates(name string) ([][]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(name)
	if err != nil {
		return nil, ErrIssuerPlan
	}
	data, readErr := io.ReadAll(io.LimitReader(file, composite.MaxTransportPEMBundleBytes+1))
	if file.Close() != nil || readErr != nil || len(data) > composite.MaxTransportPEMBundleBytes {
		return nil, ErrIssuerPlan
	}
	var certs [][]byte
	if len(data) > 0 && data[0] == 0x30 {
		certs = [][]byte{data}
	} else {
		data = bytes.TrimSpace(data)
		for len(data) > 0 {
			if len(certs) >= composite.MaxTransportCertificates || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, ErrIssuerPlan
			}
			block, rest := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
				bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
				return nil, ErrIssuerPlan
			}
			certs = append(certs, block.Bytes)
			data = bytes.TrimSpace(rest)
		}
	}
	if len(certs) == 0 || composite.CheckTransportChain(certs) != nil {
		return nil, ErrIssuerPlan
	}
	for _, der := range certs {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrIssuerPlan
		}
	}
	return certs, nil
}
