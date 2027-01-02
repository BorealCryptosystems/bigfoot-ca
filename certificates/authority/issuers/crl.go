// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// lookup returns immutable binding metadata. Access to the key itself
// requires the entry lock and a fresh check of ownership after admission.
func (c *Catalog) lookup(id uuid.UUID) (*entry, *bound, error) {
	if c == nil || c.entries[id] == nil {
		return nil, nil, ErrClosed
	}
	e := c.entries[id]
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.signer == nil {
		return nil, nil, ErrClosed
	}
	return e, e.signer, nil
}

// ProviderID returns the non-secret resource identity used to serialize
// effects on the bound provider. A retired handle returns ErrClosed.
func (c *Catalog) ProviderID(id uuid.UUID) (registry.Digest, error) {
	_, b, err := c.lookup(id)
	if err != nil {
		return registry.Digest{}, err
	}
	return b.provider, nil
}

// SignerProfile reports the exact algorithm verified at Open. This is
// metadata, never an authorization to use the provider.
func (c *Catalog) SignerProfile(id uuid.UUID) (decision.Algorithm, error) {
	_, b, err := c.lookup(id)
	if err != nil {
		return decision.Algorithm{}, err
	}
	return b.profile, nil
}

// SignCRL builds a complete list from the current journal and submits it to
// the guard for a single signing attempt. The caller supplies an authorization
// with an empty TBSHash and whole-second dates covering the current instant.
// Success returns a staged fingerprint, not evidence of publication. After
// any guard error reconcile the returned plan before taking further action.
func (c *Catalog) SignCRL(ctx context.Context, guard *registry.Guard, s *registry.Store,
	a registry.PublicationAuthorization, thisUpdate, nextUpdate time.Time,
) (registry.CRLReservation, registry.Digest, error) {
	var empty registry.CRLReservation
	var zero registry.Digest
	r := a.Reservation
	now := time.Now().UTC()
	if ctx == nil || guard == nil || s == nil || r.TBSHash != zero ||
		thisUpdate.IsZero() || thisUpdate.Nanosecond() != 0 || nextUpdate.Nanosecond() != 0 ||
		now.Before(thisUpdate) || !now.Before(nextUpdate) {
		return empty, zero, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return empty, zero, err
	}
	e, b, err := c.lookup(r.Owner.Generation)
	if err != nil {
		return empty, zero, err
	}
	if b.store != s || b.path != r.Owner || a.Provider != b.provider || a.Facts.Scope.Signer != b.profile {
		return empty, zero, ErrConflict
	}
	// A stale observation may suspend leaf issuance while still permitting
	// publication. Positive revocation or compromise always fails closed.
	if _, err = b.ready(now); err != nil {
		return empty, zero, err
	}
	chain, err := s.LoadPath(r.Owner)
	if err != nil || len(chain.DER) == 0 {
		return empty, zero, ErrPath
	}
	issuer, err := composite.ParseMixedCertificate(chain.DER[len(chain.DER)-1], limits())
	if err != nil || now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
		return empty, zero, ErrPath
	}
	list, err := publicationList(ctx, s, a, thisUpdate.UTC(), nextUpdate.UTC())
	if err != nil {
		return empty, zero, err
	}
	tbs, err := composite.MarshalUnsignedIssuerCRL(list, issuer.Raw)
	if err != nil {
		return empty, zero, err
	}
	a.Reservation.TBSHash = sha256.Sum256(tbs)
	fingerprint, err := guard.SignCRL(ctx, s, a, func() ([]byte, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.signer != b {
			return nil, ErrClosed
		}
		if err := racut.Check(ctx, racut.CRLSigning); err != nil {
			return nil, err
		}
		// A wait for the provider may cross an activation or a cutoff.
		if err := s.RecheckPublication(ctx, a); err != nil {
			return nil, err
		}
		return b.signList(issuer, list)
	})
	return a.Reservation, fingerprint, err
}

func (b *bound) signList(issuer *x509.Certificate, list *x509.RevocationList) ([]byte, error) {
	budget := limits()
	budget.MaxBytes = composite.MaxCompositeCRLDERBytes
	switch k := b.key.(type) {
	case pairKey:
		return k.signer.CreateRevocationList(list, issuer, budget)
	case singleKey:
		if _, ok := k.public.(*slhdsa.PublicKey); ok {
			return composite.CreateSLHRevocationListFromIssuer(list, issuer.Raw, k.signer, budget)
		}
		return x509.CreateRevocationList(rand.Reader, list, issuer, k.signer)
	default:
		return nil, ErrSource
	}
}

// A new same-name generation has no ordinary right to the source scope.
// Only its candidate-bound continuity plan can supply the proposed owner,
// number and decision prefix before the revision is switched.
func publicationStatus(s *registry.Store, a registry.PublicationAuthorization) (registry.CRLStatus, error) {
	r := a.Reservation
	if a.Candidate != (registry.Digest{}) {
		p, err := s.LoadProposal(a.Candidate)
		if err != nil {
			return registry.CRLStatus{}, err
		}
		for _, spec := range p.Spec.Issuers {
			if spec.Path == r.Owner && spec.ContinuityFrom != uuid.Nil {
				status, _, err := s.ContinuityPublication(a.Candidate, r.Owner)
				return status, err
			}
		}
	}
	return s.CRLStatus(r.Scope)
}

func publicationList(ctx context.Context, s *registry.Store, a registry.PublicationAuthorization,
	thisUpdate, nextUpdate time.Time,
) (*x509.RevocationList, error) {
	r := a.Reservation
	h, err := publicationStatus(s, a)
	if err != nil {
		return nil, err
	}
	number, err := h.NextNumber()
	if err != nil || h.Scope != r.Scope || number != r.Number || h.Pending != nil || h.Phase == registry.CRLSuspended ||
		h.Policy.Owner != r.Owner || h.Term != r.Term || h.Sequence != r.Sequence || h.Decisions != r.Decisions {
		return nil, registry.ErrConflict
	}
	// Every entry needs at least a SEQUENCE, INTEGER and Time. The exact
	// remaining element budget is verified after encoding, before signing.
	if r.Sequence > uint64(limits().MaxElements/3) {
		return nil, registry.ErrInvalid
	}
	n, ok := new(big.Int).SetString(number, 10)
	if !ok {
		return nil, registry.ErrInvalid
	}
	type fullName struct {
		Names []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type issuingPoint struct {
		Name fullName `asn1:"optional,tag:0"`
	}
	idp, err := asn1.Marshal(issuingPoint{
		Name: fullName{Names: []asn1.RawValue{{
			Class: asn1.ClassContextSpecific,
			Tag:   6, // uniformResourceIdentifier in GeneralName
			Bytes: []byte(h.Policy.IDP),
		}}},
	})
	if err != nil {
		return nil, registry.ErrInvalid
	}
	list := &x509.RevocationList{
		Number:     n,
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
			Critical: true,
			Value:    idp,
		}},
		RevokedCertificateEntries: make([]x509.RevocationListEntry, 0, r.Sequence),
	}
	var previous registry.Digest
	for cursor := uint64(0); cursor < r.Sequence; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := s.CRLDecisions(r.Scope, r.Sequence, cursor, 256)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return nil, registry.ErrStore
		}
		for _, d := range page {
			serial, ok := new(big.Int).SetString(d.Serial, 10)
			if !ok || d.Previous != previous || d.Request.At.After(thisUpdate) {
				return nil, registry.ErrConflict
			}
			previous, err = d.Digest()
			if err != nil {
				return nil, err
			}
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber:   serial,
				RevocationTime: d.Request.At,
				ReasonCode:     d.Request.Reason,
			})
			cursor++
		}
	}
	if previous != r.Decisions {
		return nil, registry.ErrStore
	}
	return list, nil
}
