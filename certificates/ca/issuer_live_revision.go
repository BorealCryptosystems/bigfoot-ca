// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// borrow pins service resources for a local operator action, not for issuance.
// It never acquires the runtime writer lock or a NoSQL transaction across a
// provider call. Close waits for these borrowers before closing the service.
func (s *LocalIssuerService) borrow(ctx context.Context) (func(), error) {
	if s == nil || ctx == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.life.RLock()
	if s.closed || s.service == nil || s.store == nil {
		s.life.RUnlock()
		return nil, registry.ErrClosed
	}
	if _, err := s.service.Runtime().Current(); err != nil {
		s.life.RUnlock()
		return nil, err
	}
	return s.life.RUnlock, nil
}

// PrepareNextIssuerRevision uses this live service's registry and providers.
// Inputs are local operator files, never remote request paths. The manifest
// must name the exact durable, locally active base. Its approved settings may
// change only the issuer selection, anchors, bindings and policies. Preparation
// creates no activation or CRL publication. It may coexist with a staged plan.
func (s *LocalIssuerService) PrepareNextIssuerRevision(ctx context.Context, current, next *config.Config, manifest string) (ref registry.Digest, err error) {
	release, err := s.borrow(ctx)
	if err != nil {
		return ref, err
	}
	defer release()
	b, err := s.loadRevisionCandidate(ctx, current, next, manifest, registry.Digest{})
	if err != nil {
		return ref, err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	return b.candidate.Activation.Candidate, nil
}

// PublishNextIssuerCRL explicitly publishes one new scope using an exact
// prepared candidate. Existing reservations are never replayed. A failure can
// follow a durable result; consult the registry before any other action.
func (s *LocalIssuerService) PublishNextIssuerCRL(ctx context.Context, current, next *config.Config, manifest string, candidate, scope registry.Digest) (err error) {
	if candidate == (registry.Digest{}) || scope == (registry.Digest{}) {
		return registry.ErrInvalid
	}
	release, err := s.borrow(ctx)
	if err != nil {
		return err
	}
	defer release()
	b, err := s.loadRevisionCandidate(ctx, current, next, manifest, candidate)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	status, err := s.store.CRLStatus(scope)
	if err != nil {
		return err
	}
	if status.Reserved != "" {
		return registry.ErrConflict
	}
	b.permit.Action = authority.PublishCandidate
	return s.service.Runtime().Prepublish(ctx, b.permit, b.candidate, scope)
}

// StageIssuerRevision loads one already approved local candidate. This does
// not validate an activation, publish or switch traffic. Stage rechecks its
// base and refuses overwriting another staged candidate. Ownership transfers
// only on success; refused catalogs and their private leases are released.
func (s *LocalIssuerService) StageIssuerRevision(ctx context.Context, current, next *config.Config, manifest string, candidate registry.Digest) (err error) {
	if candidate == (registry.Digest{}) {
		return registry.ErrInvalid
	}
	release, err := s.borrow(ctx)
	if err != nil {
		return err
	}
	defer release()
	if s.administration == nil {
		return authority.ErrIssuerPermission
	}
	b, err := s.loadRevisionCandidate(ctx, current, next, manifest, candidate)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	if err = s.administration.Stage(b.candidate); err != nil {
		return err
	}
	b.catalog = nil
	return nil
}

// WithdrawIssuerRevision retires only the local pending catalog. Its durable
// proposal, CSR and publication evidence remain in NoSQL. Activation still
// uses the existing authenticated administrative route and current grants.
func (s *LocalIssuerService) WithdrawIssuerRevision(ctx context.Context) error {
	release, err := s.borrow(ctx)
	if err != nil {
		return err
	}
	defer release()
	if s.administration == nil {
		return authority.ErrIssuerPermission
	}
	return s.administration.Withdraw()
}
