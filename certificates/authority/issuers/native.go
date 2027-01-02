// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// IssueNative commits a native issuance using the authenticated adapter's
// assignment, proof, policies and final rendered template. The adapter must
// validate the requested names and all template options before calling.
// Supply a signed CSR for issuance and rekey. For renewal, supply no CSR:
// the adapter authenticates the holder and the catalog recovers the exact
// public key from the archived receipt. Original binds the request and,
// when present, the exact CSR DER. Leave its SPKI,
// Serial and TBSHash empty. A nil template serial requests a random serial.
// No input is modified. The caller must not mutate inputs during this call.
//
// An error never returns certificate bytes. Once a serial has been reserved,
// the ID identifies the durable operation even if its outcome is unknown.
// Reconcile by intent and principal after any interruption. Never retry a
// signature or substitute another issuer on failure.
func (c *Catalog) IssueNative(ctx context.Context, guard *registry.Guard, s *registry.Store,
	head registry.Revision, auth registry.Authorization, csrDER []byte, template *x509.Certificate,
) (registry.Result, error) {
	if auth.Original.Protocol != registry.Native {
		return registry.Result{}, registry.ErrInvalid
	}
	return c.issueSigned(ctx, guard, s, head, auth, csrDER, template, nil, nil)
}

// IssueRA requires a separate, durable single-use journal dispatch before
// a reservation can reach the signing guard. The adapter owns the prior
// serial reservation, token consumption and authenticated peer checks.
func (c *Catalog) IssueRA(ctx context.Context, guard *registry.Guard, s *registry.Store, head registry.Revision, auth registry.Authorization, csrDER []byte, template *x509.Certificate, dispatch func(context.Context, int, int) error) (registry.Result, error) {
	if auth.Original.Protocol != registry.RA || auth.Original.Operation != registry.Issue || template == nil || template.SerialNumber == nil || dispatch == nil {
		return registry.Result{}, registry.ErrInvalid
	}
	return c.issueSigned(ctx, guard, s, head, auth, csrDER, template, dispatch, nil)
}

func (c *Catalog) issueSigned(ctx context.Context, guard *registry.Guard, s *registry.Store, head registry.Revision, auth registry.Authorization, csrDER []byte, template *x509.Certificate, dispatch func(context.Context, int, int) error, classify ACMEClassification) (registry.Result, error) {
	return c.issueSubject(ctx, guard, s, head, auth, signedLeafSubject(csrDER), template, dispatch, classify)
}

func (c *Catalog) issueSubject(ctx context.Context, guard *registry.Guard, s *registry.Store, head registry.Revision, auth registry.Authorization, source leafSubject, template *x509.Certificate, dispatch func(context.Context, int, int) error, classify ACMEClassification) (registry.Result, error) {
	var empty registry.Result
	if ctx == nil || guard == nil || s == nil || template == nil || source == nil {
		return empty, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	r := auth.Original
	if r.Revision != head.Number ||
		!r.Assignment.Valid() || r.Assignment.Path != r.Path || r.Assignment.Authority != s.AuthorityID() ||
		r.Assignment.Epoch != s.Epoch() ||
		len(r.SPKI) != 0 || r.Serial != "" || r.TBSHash != (registry.Digest{}) {
		return empty, registry.ErrConflict
	}
	if c == nil || c.membership == nil || !c.membership.TryRLock() {
		return empty, ErrClosed
	}
	defer c.membership.RUnlock()
	if c.membership.closed || c.membership.store != s {
		return empty, ErrClosed
	}
	e, b, err := c.lookup(r.Path.Generation)
	if err != nil {
		return empty, err
	}
	if b.store != s || b.path != r.Path {
		return empty, ErrSource
	}
	now := s.PopulationTime()
	current, err := s.CurrentRevision()
	if err != nil {
		return empty, err
	}
	if current != head {
		return empty, registry.ErrConflict
	}
	proposal, err := s.LoadProposal(head.Candidate)
	if err != nil {
		return empty, err
	}
	var spec registry.IssuerSpec
	if r.Protocol == registry.ACME {
		spec, err = b.acmeSpec(proposal, auth, now)
	} else {
		spec, err = b.nativeSpec(proposal, auth, template.NotBefore, template.NotAfter, now)
	}
	if err != nil {
		return empty, err
	}
	spki, err := source.key(s, r)
	if err != nil {
		return empty, err
	}
	subject, err := identity.ParseSPKI(spki)
	if err != nil || !separate(subject, b.keys) || !separate(subject, c.membership.roles) {
		return empty, ErrConflict
	}
	if err = s.CheckNonCAKey(subject); err != nil {
		return empty, errors.Join(ErrConflict, err)
	}
	leaf := *template
	if err = prepareNativeFields(s, spec, auth, spki, &leaf, now); err != nil {
		return empty, err
	}
	chain, err := s.LoadPath(r.Path)
	if err != nil || len(chain.DER) == 0 || chain.KeyRef != b.keyRef {
		return empty, ErrPath
	}
	plan, err := source.prepare(&leaf, chain.DER[len(chain.DER)-1], spki)
	if err != nil {
		return empty, err
	}
	if composite.CheckTransportChain(append(slices.Clone(chain.DER), make([]byte, plan.MaxDERSize()))) != nil {
		return empty, ErrPath
	}

	r.SPKI = bytes.Clone(spki)
	r.Serial = leaf.SerialNumber.String()
	r.TBSHash = plan.TBSHash()
	auth.Original = r
	if r.Protocol == registry.ACME {
		auth, err = classifyACME(auth, classify)
		if err != nil {
			return empty, err
		}
		r = auth.Original
	}
	// ACME derives the operation and predecessor only after checking the
	// final order. Clamp the resulting certificate before any reservation,
	// and bind the final TBS without invoking the classification twice.
	until, err := s.CheckPopulation(auth, leaf.NotBefore, leaf.NotAfter, s.PopulationTime())
	if err != nil {
		return empty, err
	}
	if until.Before(leaf.NotAfter) {
		leaf.NotAfter = until
		plan, err = source.prepare(&leaf, chain.DER[len(chain.DER)-1], spki)
		if err != nil {
			return empty, err
		}
		if composite.CheckTransportChain(append(slices.Clone(chain.DER), make([]byte, plan.MaxDERSize()))) != nil {
			return empty, ErrPath
		}
		r.TBSHash = plan.TBSHash()
	}
	if r.Assignment.Group != uuid.Nil {
		r.PopulationNotBefore = leaf.NotBefore.UTC().Truncate(time.Second)
		r.PopulationNotAfter = leaf.NotAfter.UTC().Truncate(time.Second)
	}
	auth.Original = r
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if dispatch != nil {
		size := plan.MaxDERSize()
		for i, der := range chain.DER {
			if i != 0 || len(chain.DER) == 1 {
				size += len(der)
			}
		}
		if err := dispatch(ctx, plan.MaxDERSize(), size); err != nil {
			return empty, err
		}
	}
	if r.Protocol == registry.RA {
		if err := racut.Check(ctx, racut.Engaged); err != nil {
			return empty, err
		}
	}
	if r.Protocol == registry.Native {
		if err := racut.Check(ctx, racut.NativeReserving); err != nil {
			return empty, err
		}
	}
	id, err := s.Reserve(r)
	if err != nil {
		// A write error can hide a successful reservation. Re-read the
		// exact request for diagnosis only, never resume a signing right.
		if errors.Is(err, registry.ErrUncertain) {
			prior, lookup := s.ByIntent(r.Protocol, r.Intent, r.Principal)
			if lookup == nil && reflect.DeepEqual(prior.Request, r) {
				return registry.Result{ID: prior.ID}, err
			}
		}
		return empty, err
	}
	pending := registry.Result{ID: id}
	if r.Protocol == registry.Native {
		if err := racut.Check(ctx, racut.NativeAllocated); err != nil {
			return pending, err
		}
	}
	if r.Protocol == registry.RA {
		if err := racut.Check(ctx, racut.Allocated); err != nil {
			return pending, err
		}
	}
	binding := registry.Binding{Provider: b.provider, Class: b.class, Participants: proposal.Participants}
	footprint, err := guard.Describe(s, id, head, binding, auth)
	if err != nil {
		return pending, err
	}
	_, err = guard.Commit(ctx, footprint, func() ([]byte, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.signer != b {
			return nil, ErrClosed
		}
		if r.Protocol == registry.RA {
			if err := racut.Check(ctx, racut.Signing); err != nil {
				return nil, err
			}
		}
		if r.Protocol == registry.Native {
			if err := racut.Check(ctx, racut.NativeSigning); err != nil {
				return nil, err
			}
		}
		// Taking the signer lock can cross a policy boundary. Do not carry
		// the earlier dispatch decision through that wait.
		if err := footprint.RecheckPopulation(ctx); err != nil {
			return nil, err
		}
		switch key := b.key.(type) {
		case singleKey:
			signed, err := plan.Sign(key.signer)
			if err == nil && r.Protocol == registry.Native {
				if err := racut.Check(ctx, racut.NativeSigned); err != nil {
					return nil, err
				}
			}
			return signed, err
		case pairKey:
			return plan.SignComposite(key.signer)
		default:
			return nil, ErrSource
		}
	})
	if err != nil {
		return pending, err
	}
	if r.Protocol == registry.Native {
		if err := racut.Check(ctx, racut.NativeIssued); err != nil {
			return pending, err
		}
	}
	delivered, err := guard.Deliver(ctx, s, id, r.Principal)
	if err != nil {
		return pending, err
	}
	return delivered, nil
}

func nativeSubject(s *registry.Store, r registry.Request, der []byte) ([]byte, error) {
	operation := r.Operation
	if r.Protocol == registry.ACME {
		operation = registry.Issue
	}
	switch operation {
	case registry.Renew:
		if len(der) != 0 || r.CSRHash != (registry.Digest{}) {
			return nil, ErrProof
		}
		result, err := s.Receipt(r.Previous)
		if err != nil {
			return nil, err
		}
		leaf, err := composite.ParseMixedCertificate(result.Leaf, limits())
		if err != nil {
			return nil, ErrProof
		}
		return leaf.RawSubjectPublicKeyInfo, nil
	case registry.Issue, registry.Rekey:
		if len(der) == 0 || r.CSRHash != sha256.Sum256(der) {
			return nil, ErrProof
		}
		request, err := casapi.ParseSignatureRequest(der, limits())
		if err != nil {
			return nil, ErrProof
		}
		csr, err := request.SignatureProjection()
		if err != nil {
			return nil, ErrProof
		}
		return csr.RawSubjectPublicKeyInfo, nil
	default:
		return nil, registry.ErrInvalid
	}
}

func (b *bound) nativeSpec(p registry.Proposal, a registry.Authorization, before, after, now time.Time) (registry.IssuerSpec, error) {
	var zero registry.IssuerSpec
	f := a.Facts
	f.Now = now
	if f.Scope.Protocol != decision.Native || f.Scope.Generation != b.path.Generation ||
		f.Scope.Signer != b.profile || registry.Operation(f.Intent) != a.Original.Operation ||
		(f.Previous == nil) != (a.Original.Operation == registry.Issue) || f.Account != "" || sha256.Sum256([]byte(f.Scope.Provisioner)) != a.Original.Provisioner {
		return zero, registry.ErrConflict
	}
	operation, err := b.store.EvaluateAssignment(a, before, after, now)
	if err != nil {
		return zero, err
	}
	if operation != f.Intent {
		return zero, registry.ErrConflict
	}
	fresh, err := b.ready(now)
	if err != nil {
		return zero, err
	}
	if !fresh {
		return zero, ErrPath
	}
	for _, spec := range p.Spec.Issuers {
		if spec.Path == b.path && spec.KeyRef == b.keyRef && spec.Profile == b.profile && spec.State == f.State &&
			(spec.State == decision.Active || spec.State == decision.Restricted) {
			return spec, nil
		}
	}
	return zero, registry.ErrConflict
}

func prepareNativeFields(s *registry.Store, spec registry.IssuerSpec, a registry.Authorization,
	spki []byte, leaf *x509.Certificate, now time.Time,
) error {
	public, algorithm, err := issuanceSubjectKey(a, spki)
	mask, ok := decision.ExtendedUsages(leaf.ExtKeyUsage)
	subject := decision.Profile{Algorithm: algorithm, Usage: leaf.KeyUsage, Extended: mask}
	if err != nil || !ok || len(leaf.UnknownExtKeyUsage) != 0 || subject != a.Facts.Scope.Subject ||
		leaf.NotBefore.IsZero() || leaf.NotBefore.Truncate(time.Second).After(now) || !now.Before(leaf.NotAfter.Truncate(time.Second)) {
		return registry.ErrConflict
	}
	// Even non-URI distribution point names can affect a consumer. Reject
	// raw overrides rather than comparing only the parsed URI projection.
	for _, ext := range leaf.ExtraExtensions {
		if ext.Id.Equal([]int{2, 5, 29, 31}) || ext.Id.Equal([]int{2, 5, 29, 28}) {
			return registry.ErrConflict
		}
	}
	if spec.CRLScope == (registry.Digest{}) {
		if len(leaf.CRLDistributionPoints) != 0 {
			return registry.ErrConflict
		}
	} else {
		if spec.CRLScope != a.Original.Publication {
			return registry.ErrConflict
		}
		status, err := s.CRLStatus(spec.CRLScope)
		if err != nil || status.Policy.Owner != spec.Path || status.Phase != registry.CRLOpen {
			return registry.ErrConflict
		}
		if _, err = s.PublishedCRL(spec.CRLScope, now); err != nil {
			return err
		}
		points := []string{status.Policy.IDP}
		if len(leaf.CRLDistributionPoints) != 0 && !slices.Equal(leaf.CRLDistributionPoints, points) {
			return registry.ErrConflict
		}
		leaf.CRLDistributionPoints = points
	}
	if leaf.SerialNumber == nil {
		// Uniform positive serial in the existing 128-bit native range.
		one := big.NewInt(1)
		max := new(big.Int).Lsh(one, 128)
		n, err := rand.Int(rand.Reader, max.Sub(max, one))
		if err != nil {
			return err
		}
		leaf.SerialNumber = n.Add(n, one)
	}
	if serialpolicy.ReservedClassicSQL(leaf.SerialNumber) && a.Original.Protocol != registry.ACME {
		return registry.ErrInvalid
	}
	if len(leaf.SubjectKeyId) == 0 {
		switch public.(type) {
		case *composite.PublicKey, *slhdsa.PublicKey, *mlkem.PublicKey:
			// RFC 7093 section 2, method 4, over the canonical SPKI.
			hash := sha256.Sum256(spki)
			leaf.SubjectKeyId = bytes.Clone(hash[:])
		default:
			leaf.SubjectKeyId, err = x509util.GenerateSubjectKeyID(public)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
