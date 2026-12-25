// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// IssueNative commits a new issuance using the authenticated adapter's
// assignment, proof, policies and final rendered template. The adapter must
// validate the requested names and all template options before calling.
// Original binds the complete request and the exact CSR DER. Leave its SPKI,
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
	var empty registry.Result
	if ctx == nil || guard == nil || s == nil || template == nil || len(csrDER) == 0 || len(csrDER) > limits().MaxBytes {
		return empty, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	r := auth.Original
	if r.Protocol != registry.Native || r.Operation != registry.Issue || r.Revision != head.Number ||
		!r.Assignment.Valid() || r.Assignment.Path != r.Path || r.Assignment.Authority != s.AuthorityID() ||
		r.Assignment.Epoch != s.Epoch() || r.CSRHash != sha256.Sum256(csrDER) ||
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
	key, ok := b.key.(singleKey)
	if !ok || b.store != s || b.path != r.Path {
		return empty, ErrSource
	}
	now := time.Now().UTC()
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
	spec, err := b.nativeSpec(proposal, auth, now)
	if err != nil {
		return empty, err
	}
	csr, err := x509.ParseCertificateRequest(bytes.Clone(csrDER))
	if err != nil || csr.CheckSignature() != nil {
		return empty, ErrProof
	}
	subject, err := identity.ParseSPKI(csr.RawSubjectPublicKeyInfo)
	if err != nil || !separate(subject, b.keys) || !separate(subject, c.membership.roles) || s.CheckNonCAKey(subject) != nil {
		return empty, ErrConflict
	}
	leaf := *template
	if err = prepareNativeFields(s, spec, auth, csr, &leaf, now); err != nil {
		return empty, err
	}
	chain, err := s.LoadPath(r.Path)
	if err != nil || len(chain.DER) == 0 || chain.KeyRef != b.keyRef {
		return empty, ErrPath
	}
	plan, err := composite.PrepareRoutedLeaf(&leaf, chain.DER[len(chain.DER)-1], csr.RawSubjectPublicKeyInfo, limits())
	if err != nil {
		return empty, err
	}
	if composite.CheckTransportChain(append(slices.Clone(chain.DER), make([]byte, plan.MaxDERSize()))) != nil {
		return empty, ErrPath
	}

	r.SPKI = bytes.Clone(csr.RawSubjectPublicKeyInfo)
	r.Serial = leaf.SerialNumber.String()
	r.TBSHash = plan.TBSHash()
	auth.Original = r
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	id, err := s.Reserve(r)
	if err != nil {
		return empty, err
	}
	pending := registry.Result{ID: id}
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
		return plan.Sign(key.signer)
	})
	if err != nil {
		return pending, err
	}
	delivered, err := guard.Deliver(ctx, s, id, r.Principal)
	if err != nil {
		return pending, err
	}
	return delivered, nil
}

func (b *bound) nativeSpec(p registry.Proposal, a registry.Authorization, now time.Time) (registry.IssuerSpec, error) {
	var zero registry.IssuerSpec
	f := a.Facts
	f.Now = now
	if f.Scope.Protocol != decision.Native || f.Scope.Generation != b.path.Generation ||
		f.Scope.Signer != b.profile || f.Intent != decision.Issue || f.Proof != decision.SignedRequest ||
		f.Previous != nil || f.Account != "" || sha256.Sum256([]byte(f.Scope.Provisioner)) != a.Original.Provisioner {
		return zero, registry.ErrConflict
	}
	grant := decision.EvaluateBoth(f, a.Initial, a.Current)
	if !grant.Allowed() || grant.Operation != decision.Issue {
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
	csr *x509.CertificateRequest, leaf *x509.Certificate, now time.Time,
) error {
	_, algorithm, err := nativePublic(csr.RawSubjectPublicKeyInfo)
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
	if serialpolicy.ReservedClassicSQL(leaf.SerialNumber) {
		return registry.ErrInvalid
	}
	if len(leaf.SubjectKeyId) == 0 {
		leaf.SubjectKeyId, err = x509util.GenerateSubjectKeyID(csr.PublicKey)
		if err != nil {
			return err
		}
	}
	return nil
}
