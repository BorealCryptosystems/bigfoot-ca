// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// PrepareNextIssuerRevision saves an inactive proposal for an existing active
// registry. current and runtimeFile independently pin the running selection;
// next and manifest describe the proposed selection and explicit approval.
// Stop writers and protect all input files and ancestors before calling.
// Neither preparation nor cleanup activates a revision or publishes a CRL.
// Retain the returned digest for local staging and explicit administration.
func PrepareNextIssuerRevision(ctx context.Context, current, next *config.Config, runtimeFile, manifest string) (ref registry.Digest, err error) {
	b, err := openNextIssuerRevision(ctx, current, next, runtimeFile, manifest, registry.Digest{})
	if err != nil {
		return ref, err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	return b.candidate.Activation.Candidate, nil
}

// PublishNextIssuerCRL publishes only the named, never-reserved scope of an
// exact prepared revision. The current service is reopened locally to validate
// its bindings; no listener or network request is started. Existing, uncertain
// or completed reservations are refused, not replayed. Errors may follow a
// durable publication; inspect its status instead of repeating the operation.
func PublishNextIssuerCRL(ctx context.Context, current, next *config.Config, runtimeFile, manifest string, candidate, scope registry.Digest) (err error) {
	if candidate == (registry.Digest{}) || scope == (registry.Digest{}) {
		return registry.ErrInvalid
	}
	b, err := openNextIssuerRevision(ctx, current, next, runtimeFile, manifest, candidate)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	status, err := b.owned.store.CRLStatus(scope)
	if err != nil {
		return err
	}
	if status.Reserved != "" {
		return registry.ErrConflict
	}
	b.permit.Action = authority.PublishCandidate
	return b.owned.service.Runtime().Prepublish(ctx, b.permit, b.candidate, scope)
}

func openNextIssuerRevision(ctx context.Context, current, next *config.Config, runtimeFile, manifest string, expected registry.Digest) (*issuerBootstrap, error) {
	owned, err := LoadIssuerService(ctx, current, runtimeFile)
	if err != nil {
		return nil, err
	}
	if owned.document.PendingRevision != nil {
		return nil, errors.Join(ErrIssuerServiceFile, owned.Close())
	}
	b, err := owned.loadRevisionCandidate(ctx, current, next, manifest, expected)
	if err != nil {
		if errors.Is(err, issuers.ErrClose) {
			return nil, err
		}
		return nil, errors.Join(err, owned.Close())
	}
	b.borrowed = false
	return b, nil
}
