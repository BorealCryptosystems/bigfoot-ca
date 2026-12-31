// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// CreateIssuerCSR is the local operator enrollment on the running service.
// It uses the existing enrollment file, reservation and source checks, sharing
// provider leases without reopening the registry. A pending parent response
// grants no issuance rights and does not suspend the current selection.
// If an independent CSR or import commits the name first, this signature
// is discarded. No losing CSR is returned and no signature is replayed.
func (s *LocalIssuerService) CreateIssuerCSR(ctx context.Context, filename string) (result *IssuerEnrollmentResult, err error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	resources := &LocalIssuerService{pool: s.providerPool()}
	defer func() {
		if !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, resources.Close())
		}
	}()
	return createIssuerCSR(ctx, s.store, filename, resources, true)
}

// EnrollmentCSR reads the original saved request without calling a signer.
func (s *LocalIssuerService) EnrollmentCSR(ctx context.Context, id uuid.UUID) (registry.Enrollment, []byte, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return registry.Enrollment{}, nil, err
	}
	defer release()
	return s.store.EnrollmentCSR(id)
}

// PinAnchor records the existing independent, exact local approval. This
// method is not a remote endpoint and does not confer authority on a digest
// supplied by a remote caller. No root private key is opened.
func (s *LocalIssuerService) PinAnchor(ctx context.Context, der []byte, expected registry.Digest, at time.Time) error {
	release, err := s.borrow(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.store.PinAnchor(der, expected, at)
}

// RegisterPath imports the chain for the exact enrolled identity. All chain,
// key, role and anchor checks remain in the common registry owner.
func (s *LocalIssuerService) RegisterPath(ctx context.Context, id uuid.UUID, keyRef, anchor registry.Digest, intermediates [][]byte, at time.Time) (registry.Path, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return registry.Path{}, err
	}
	defer release()
	return s.store.RegisterPath(id, keyRef, anchor, intermediates, at)
}

// RecordParent applies the existing signed parent-status checks.
func (s *LocalIssuerService) RecordParent(ctx context.Context, path registry.Path, der []byte, at time.Time, maxAgeSeconds uint64) error {
	release, err := s.borrow(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.store.RecordParent(path, der, at, maxAgeSeconds)
}

// RegisterCRLScope records an inactive scope, without reserving or publishing.
func (s *LocalIssuerService) RegisterCRLScope(ctx context.Context, scope registry.CRLScope) (registry.Digest, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return registry.Digest{}, err
	}
	defer release()
	return s.store.RegisterCRLScope(scope)
}

// PrepareIssuerContinuity retains the existing approved continuity contract.
// It neither activates the resulting proposal nor grants new remote powers.
func (s *LocalIssuerService) PrepareIssuerContinuity(ctx context.Context, filename string, maxBytes int, approved registry.Digest) (IssuerContinuityInspection, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return IssuerContinuityInspection{}, err
	}
	defer release()
	return PrepareIssuerContinuity(ctx, s.store, filename, maxBytes, approved)
}

// InspectIssuerContinuity computes the exact local dossier reference without
// changing the live selection or reserving an issuance.
func (s *LocalIssuerService) InspectIssuerContinuity(ctx context.Context, filename string, maxBytes int) (IssuerContinuityInspection, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return IssuerContinuityInspection{}, err
	}
	defer release()
	return InspectIssuerContinuity(ctx, s.store, filename, maxBytes)
}

// CheckIssuerContinuity observes previously approved evidence without replay.
func (s *LocalIssuerService) CheckIssuerContinuity(ctx context.Context, filename string, maxBytes int) (IssuerContinuityInspection, error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return IssuerContinuityInspection{}, err
	}
	defer release()
	return CheckIssuerContinuity(ctx, s.store, filename, maxBytes)
}
