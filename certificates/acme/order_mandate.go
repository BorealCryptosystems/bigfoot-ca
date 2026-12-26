// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type orderMandateStore interface {
	CheckOrderMandate(context.Context, *Order) error
}

// Check the typed proof against the full identifier set before collecting
// successor facts. In particular a common name cannot hide an extra SAN.
func (o *Order) verifyOrderSubject(csr *x509.CertificateRequest) error {
	denied := NewError(ErrorBadCSRType, "ACME proof differs from order")
	if _, ok := replacementSet(o.Identifiers); !ok {
		return denied
	}
	if o.PoP != nil {
		if csr != nil || !o.PoP.Valid() || numberOfIdentifierType(PoP, o.Identifiers) != 1 {
			return denied
		}
		for _, id := range o.Identifiers {
			if id.Type != DNS && id.Type != IP && id.Type != PoP {
				return denied
			}
		}
		return nil
	}
	if csr == nil || len(csr.EmailAddresses) != 0 || numberOfIdentifierType(PoP, o.Identifiers) != 0 {
		return denied
	}
	leaf := &x509.Certificate{Extensions: csr.Extensions}
	permanent := o.Identifiers[0].Type == PermanentIdentifier
	other, err := validateClassicSQLGeneralNames(leaf, permanent)
	if err != nil {
		return denied
	}
	if permanent {
		if len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.URIs) > 0 ||
			csr.Subject.CommonName != "" && csr.Subject.CommonName != o.Identifiers[0].Value {
			return denied
		}
		if other != 0 {
			leaf.Subject = csr.Subject
			if ValidateIssuedOrderIdentifiers(o, leaf, csr) != nil {
				return denied
			}
		}
		return nil
	}
	if other != 0 {
		return denied
	}
	seen := make(map[string]bool)
	projection := *csr
	projection.DNSNames = slices.Clone(csr.DNSNames)
	projection.IPAddresses = append([]net.IP(nil), csr.IPAddresses...)
	for i, value := range projection.DNSNames {
		name := replacementDNS(value)
		if name == "" || seen[name] {
			return denied
		}
		seen[name] = true
		projection.DNSNames[i] = name
	}
	for _, value := range projection.IPAddresses {
		if value.To16() == nil || seen[value.String()] {
			return denied
		}
		seen[value.String()] = true
	}
	for _, value := range projection.URIs {
		if value == nil || !value.IsAbs() || seen[value.String()] {
			return denied
		}
		seen[value.String()] = true
	}
	if o.containsWireIdentifiers() {
		if _, err := createWireSubject(o, &projection); err != nil {
			return denied
		}
		projection.Subject.CommonName = ""
	}
	normalized := *o
	normalized.Identifiers = slices.Clone(o.Identifiers)
	for i, id := range normalized.Identifiers {
		if id.Type == DNS {
			normalized.Identifiers[i].Value = replacementDNS(id.Value)
		}
	}
	if name := projection.Subject.CommonName; name != "" && net.ParseIP(name) == nil {
		projection.Subject.CommonName = replacementDNS(name)
		if projection.Subject.CommonName == "" {
			return denied
		}
	}
	if _, err = normalized.sans(canonicalize(&projection)); err != nil {
		return denied
	}
	return nil
}

func (o *Order) verifyFinalMandate(ctx context.Context, db DB, p Provisioner, csr *x509.CertificateRequest) (*Certificate, decision.Link, error) {
	if o == nil || p == nil || p.GetID() != o.ProvisionerID || o.AccountID == "" || ctx == nil || ctx.Err() != nil {
		return nil, 0, NewError(ErrorUnauthorizedType, "ACME order holder differs")
	}
	if err := o.verifyOrderSubject(csr); err != nil {
		return nil, 0, err
	}
	var previous *Certificate
	var link decision.Link
	var err error
	if o.Replaces != "" {
		previous, link, err = CheckReplacement(ctx, db, o.AccountID, p, o.Identifiers, o.Replaces, o.ReplacementOverlap)
		if err != nil {
			return nil, 0, err
		}
	}
	store, ok := db.(orderMandateStore)
	if !ok {
		return nil, 0, NewErrorISE("ACME order mandate storage unavailable")
	}
	if err = store.CheckOrderMandate(ctx, o); err != nil {
		var problem *Error
		if errors.As(err, &problem) {
			return nil, 0, problem
		}
		return nil, 0, WrapErrorISE(err, "ACME mandate verification failed")
	}
	return previous, link, nil
}

// ClassifyFinalization binds the CSR (or stored KEM proof) and rendered
// request to the authenticated order. Only the trusted issuance adapter may
// supply policies and final template facts. Repeat after rendering and before
// engagement. A successful classification alone never permits signing.
func (o *Order) ClassifyFinalization(ctx context.Context, db DB, p Provisioner, s *registry.Store,
	grant registry.Authorization, der []byte,
) (registry.Authorization, error) {
	var empty registry.Authorization
	if o == nil || o.Assignment == nil || s == nil || grant.Original.Assignment != *o.Assignment ||
		grant.Original.Order != sha256.Sum256([]byte(o.ID)) || grant.Facts.Account != o.AccountID ||
		grant.Facts.Scope.Provisioner != o.ProvisionerID {
		return empty, registry.ErrConflict
	}
	expectedBinding := authority.ACMEOrderBinding{
		Assignment: *o.Assignment, OrderID: o.ID, AccountID: o.AccountID,
		ProvisionerID: o.ProvisionerID, InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
	}
	expectedHash, err := expectedBinding.RequestDigest(grant.Original.CSRHash)
	if err != nil || expectedHash != grant.Original.RequestHash {
		return empty, registry.ErrConflict
	}
	var csr *x509.CertificateRequest
	if o.PoP == nil {
		request, err := casapi.ParseSignatureRequest(der, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
		if err != nil {
			return empty, registry.ErrInvalid
		}
		csr, err = request.SignatureProjection()
		if err != nil || csr == nil || !bytes.Equal(grant.Original.SPKI, csr.RawSubjectPublicKeyInfo) ||
			grant.Original.CSRHash != sha256.Sum256(der) || grant.Facts.Proof != decision.OrderAndCSR {
			return empty, registry.ErrConflict
		}
	} else if len(der) != 0 || grant.Original.CSRHash != (registry.Digest{}) ||
		!bytes.Equal(grant.Original.SPKI, o.PoP.SubjectSPKI) || grant.Facts.Proof != decision.OrderAndKEM {
		return empty, registry.ErrConflict
	}
	prior, link, err := o.verifyFinalMandate(ctx, db, p, csr)
	if err != nil {
		return empty, err
	}
	var raw []byte
	if prior != nil {
		raw = prior.Leaf.Raw
		if len(raw) == 0 {
			return empty, registry.ErrInvalid
		}
		recorded, err := s.ByLeaf(raw)
		if err != nil {
			return empty, err
		}
		if recorded.Request.Order != sha256.Sum256([]byte(prior.OrderID)) {
			return empty, registry.ErrConflict
		}
	}
	now, err := acmeDecisionNow(ctx, db)
	if err != nil {
		return empty, err
	}
	return s.ClassifyACME(grant, raw, link, now)
}
