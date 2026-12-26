// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// ACMEClassification checks the authenticated order against the rendered
// certificate and trusted policy snapshots. Use Store.ClassifyACME only after
// revalidating the order's account, identifiers, proof and replacement link.
// Classification grants no signing right on its own.
type ACMEClassification func(registry.Authorization) (registry.Authorization, error)

// IssueACME prepares a certificate under the order's fixed assignment, then
// classifies its operation before reserving a signing effect. The adapter
// commits its one-use order claim in dispatch. A failure never authorizes
// another signature. Recover a persisted result using the original intent.
// csrDER contains the exact verified CSR, including a composite or SLH proof.
func (c *Catalog) IssueACME(ctx context.Context, guard *registry.Guard, s *registry.Store,
	head registry.Revision, auth registry.Authorization, csrDER []byte, template *x509.Certificate,
	classify ACMEClassification, dispatch func(context.Context, int, int) error,
) (registry.Result, error) {
	return c.issueACMESubject(ctx, guard, s, head, auth, signedLeafSubject(csrDER), template, classify, dispatch)
}

func (c *Catalog) issueACMESubject(ctx context.Context, guard *registry.Guard, s *registry.Store,
	head registry.Revision, auth registry.Authorization, subject leafSubject, template *x509.Certificate,
	classify ACMEClassification, dispatch func(context.Context, int, int) error,
) (registry.Result, error) {
	r, f := auth.Original, auth.Facts
	if r.Protocol != registry.ACME || r.Operation != "" || r.Previous != uuid.Nil ||
		f.Intent != "" || f.Previous != nil || f.Scope.Protocol != decision.ACME ||
		f.Proof != decision.OrderAndCSR || f.Account == "" ||
		r.Account != sha256.Sum256([]byte(f.Account)) || r.Order == (registry.Digest{}) ||
		classify == nil || dispatch == nil {
		return registry.Result{}, registry.ErrInvalid
	}
	return c.issueSubject(ctx, guard, s, head, auth, subject, template, dispatch, classify)
}

func classifyACME(before registry.Authorization, classify ACMEClassification) (registry.Authorization, error) {
	if classify == nil {
		return registry.Authorization{}, registry.ErrInvalid
	}
	original := before.Original
	original.SPKI = bytes.Clone(original.SPKI)
	input := before
	input.Original.SPKI = bytes.Clone(before.Original.SPKI)
	for _, policy := range []*decision.Policy{&input.Initial, &input.Current} {
		if policy.Exception != nil {
			exception := *policy.Exception
			policy.Exception = &exception
		}
	}
	after, err := classify(input)
	if err != nil {
		return registry.Authorization{}, err
	}
	unchanged := after.Original
	unchanged.Operation = original.Operation
	unchanged.Previous = original.Previous
	facts := after.Facts
	facts.Previous = before.Facts.Previous
	facts.Now = before.Facts.Now
	if !reflect.DeepEqual(unchanged, original) ||
		!reflect.DeepEqual(after.Initial, before.Initial) || !reflect.DeepEqual(after.Current, before.Current) ||
		!reflect.DeepEqual(facts, before.Facts) {
		return registry.Authorization{}, registry.ErrConflict
	}
	verdict := decision.EvaluateBoth(after.Facts, after.Initial, after.Current)
	if !verdict.Allowed() || registry.Operation(verdict.Operation) != after.Original.Operation {
		return registry.Authorization{}, registry.ErrConflict
	}
	return after, nil
}

func (b *bound) acmeSpec(p registry.Proposal, a registry.Authorization, now time.Time) (registry.IssuerSpec, error) {
	f := a.Facts
	if f.Scope.Protocol != decision.ACME || f.Scope.Generation != b.path.Generation ||
		f.Scope.Signer != b.profile || f.Account == "" ||
		a.Original.Account != sha256.Sum256([]byte(f.Account)) ||
		a.Original.Provisioner != sha256.Sum256([]byte(f.Scope.Provisioner)) {
		return registry.IssuerSpec{}, registry.ErrConflict
	}
	fresh, err := b.ready(now)
	if err != nil {
		return registry.IssuerSpec{}, err
	}
	if !fresh {
		return registry.IssuerSpec{}, ErrPath
	}
	for _, spec := range p.Spec.Issuers {
		if spec.Path == b.path && spec.KeyRef == b.keyRef && spec.Profile == b.profile && spec.State == f.State &&
			(spec.State == decision.Active || spec.State == decision.Restricted) {
			return spec, nil
		}
	}
	return registry.IssuerSpec{}, registry.ErrConflict
}
