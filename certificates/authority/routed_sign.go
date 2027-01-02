// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// UsesIssuerRuntime reports whether the authority requires revision-bound routing,
// including while the initial revision is unavailable.
func (a *Authority) UsesIssuerRuntime() bool { return a != nil && a.issuerRuntime != nil }

// AssignACMEOrder keeps the revision stable through durable order creation.
// An empty assignment is reserved for installations without a registry.
func (a *Authority) AssignACMEOrder(ctx context.Context, provisioner string, create func(registry.Assignment) error) error {
	return a.assignACMEOrder(ctx, provisioner, registry.Digest{}, nil, create)
}

// AssignAuthenticatedACMEOrder selects the fixed population binding of the
// authenticated account. The account ID must come from verified ACME context.
func (a *Authority) AssignAuthenticatedACMEOrder(ctx context.Context, provisioner, account string, create func(registry.Assignment) error) error {
	if account == "" {
		return registry.ErrInvalid
	}
	return a.assignACMEOrder(ctx, provisioner, sha256.Sum256([]byte(account)), nil, create)
}

// AssignAuthenticatedACMEReplacement binds a managed replacement order to
// the exact leaf validated for the authenticated account and provisioner.
// Its signing rights and operation are determined only at finalization.
func (a *Authority) AssignAuthenticatedACMEReplacement(ctx context.Context, provisioner, account string, leaf []byte, create func(registry.Assignment) error) error {
	if !a.UsesIssuerRuntime() || account == "" || len(leaf) == 0 {
		return registry.ErrInvalid
	}
	return a.assignACMEOrder(ctx, provisioner, sha256.Sum256([]byte(account)), leaf, create)
}

func (a *Authority) assignACMEOrder(ctx context.Context, provisioner string, principal registry.Digest, leaf []byte, create func(registry.Assignment) error) error {
	if a == nil || ctx == nil || create == nil || provisioner == "" {
		return registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.UsesIssuerRuntime() {
		return create(registry.Assignment{})
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return ErrRevisionRequired
	}
	x := snap.lists
	if leaf != nil {
		return x.guard.AssignAuthenticatedReplacement(ctx, x.store, snap.revision, provisioner, principal, leaf, create)
	}
	return x.guard.AssignAuthenticatedOrder(ctx, x.store, snap.revision, provisioner, principal, create)
}

type nativeRoute struct {
	ra         bool
	request    casapi.X509Request
	profile    string
	point      string
	assignment registry.Assignment
	snap       *issuerSnapshot
	spec       registry.IssuerSpec
}

func (r *nativeRoute) distributionPoint(leaf *x509.Certificate) error {
	if len(leaf.CRLDistributionPoints) != 0 {
		return errors.New("template cannot select a distribution point")
	}
	for _, ext := range leaf.ExtraExtensions {
		if ext.Id.Equal([]int{2, 5, 29, 31}) || ext.Id.Equal([]int{2, 5, 29, 28}) {
			return errors.New("template cannot override revocation scope")
		}
	}
	if r.point != "" {
		leaf.CRLDistributionPoints = []string{r.point}
	}
	return nil
}

// SignRouted authorizes JWK, X5C, OIDC and service-account credentials through
// the selected catalog. Only JWK accepts an explicit generation selector;
// the other adapters require an operator-configured fixed binding.
// Omit selector with nil. A choice requires one canonical generation UUID
// matching the signed issuerGeneration claim. A selectable binding also
// requires cnf.x5rt#S256 over the exact CSR DER, even on default selection.
// The returned chain starts with the committed leaf. A nonzero ID on error
// means a reservation exists and must be reconciled before further action.
func (a *Authority) SignRouted(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, ott string, selector []string) ([]*x509.Certificate, uuid.UUID, error) {
	return a.SignRoutedWithPopulation(ctx, csr, opts, ott, selector, nil)
}

// SignRoutedWithPopulation binds a group name and an optional generation to an
// authorized JWK request. Pass nil to omit either selection. An explicit group
// must appear exactly once in both the request and the signed claims. The CA
// resolves its stable ID and checks the exact CSR before consuming the token.
func (a *Authority) SignRoutedWithPopulation(ctx context.Context, csr *x509.CertificateRequest, opts provisioner.SignOptions, ott string, selector, group []string) ([]*x509.Certificate, uuid.UUID, error) {
	if !a.UsesIssuerRuntime() || ctx == nil || a.mtcRole || a.db == nil || csr == nil || len(csr.Raw) > config.MaxConfigurationFileSize ||
		len(ott) == 0 || len(ott) > config.MaxConfigurationFileSize || (selector != nil && len(selector) != 1) || (group != nil && len(group) != 1) || len(opts.TemplateData) > config.MaxConfigurationFileSize {
		return nil, uuid.Nil, errs.BadRequest("invalid routed signing request")
	}
	if err := ctx.Err(); err != nil {
		return nil, uuid.Nil, err
	}
	request, err := casapi.ParseSignatureRequest(bytes.Clone(csr.Raw), issuerDERLimits)
	if err != nil {
		return nil, uuid.Nil, errs.BadRequest("invalid signed CSR")
	}
	parsed, err := request.SignatureProjection()
	if err != nil {
		return nil, uuid.Nil, errs.BadRequest("invalid CSR")
	}
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
	raw, err := a.authorizeToken(NewContextWithSkipTokenReuse(ctx), ott)
	if err != nil || !a.activeX509Provisioner(raw) {
		return nil, uuid.Nil, errs.Unauthorized("invalid signing credential")
	}
	if raw.GetType() == provisioner.TypeX5C || raw.GetType() == provisioner.TypeOIDC || raw.GetType() == provisioner.TypeK8sSA {
		if group != nil {
			return nil, uuid.Nil, errs.Forbidden("credential requires a fixed population binding")
		}
		return a.signRoutedFixedJWT(ctx, raw, request, parsed, opts, ott, selector)
	}
	p, ok := raw.(*provisioner.JWK)
	if !ok {
		return nil, uuid.Nil, errs.Unauthorized("invalid signing credential")
	}
	options, err := p.AuthorizeSign(ctx, ott)
	if err != nil {
		return nil, uuid.Nil, errs.Unauthorized("invalid signing credential")
	}
	for _, o := range options {
		if prov, ok := o.(provisioner.Interface); ok && prov != p {
			return nil, uuid.Nil, errs.Forbidden("indirect signing is unavailable")
		}
	}
	req, jti, err := nativeSelection(p, ott, selector, group, parsed.Raw, opts)
	if err != nil {
		return nil, uuid.Nil, errs.Forbidden("invalid signed request binding")
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, uuid.Nil, errs.New(http.StatusServiceUnavailable, "issuer revision unavailable")
	}
	route, err := snap.selectNative(ctx, req, opts)
	if err != nil {
		return nil, uuid.Nil, routedRefusal(err, errs.Forbidden("issuer assignment refused"))
	}
	route.request = request
	if err := a.useVerifiedTokenID("consumed", jti); err != nil {
		return nil, uuid.Nil, errs.Unauthorized("one-time authorization unavailable")
	}
	return a.issueRouted(ctx, route, req, parsed, p, opts, options)
}

func (a *Authority) issueRouted(ctx context.Context, route *nativeRoute, req registry.Selection, parsed *x509.CertificateRequest, p provisioner.Interface,
	opts provisioner.SignOptions, options []provisioner.SignOption) ([]*x509.Certificate, uuid.UUID, error) {
	snap := route.snap
	var result registry.Result
	var issuanceErr error
	issue := func(leaf *x509.Certificate, prov provisioner.Interface, _ *casapi.ProvisionerInfo) ([]*x509.Certificate, error) {
		if prov != p || !a.activeX509Provisioner(p) {
			return nil, registry.ErrConflict
		}
		auth, err := route.authorize(req, parsed, leaf)
		if err != nil {
			return nil, err
		}
		x := snap.lists
		result, err = x.signers.IssueNative(ctx, x.guard, x.store, snap.revision, auth, parsed.Raw, leaf)
		issuanceErr = err
		if err != nil {
			return nil, err
		}
		return route.chain(result)
	}
	chain, prov, err := a.renderX509(ctx, parsed, opts, route, issue, options...)
	if err != nil {
		err = routedRefusal(err, errs.Forbidden("certificate issuance refused"))
		if result.ID != uuid.Nil || issuanceUnavailable(issuanceErr) {
			err = errs.New(http.StatusServiceUnavailable, "issuance outcome requires reconciliation")
		}
	}
	a.meter.X509Signed(chain, prov, err)
	return chain, result.ID, err
}

func issuanceUnavailable(err error) bool {
	return errors.Is(err, registry.ErrUncertain) || errors.Is(err, registry.ErrStore) || errors.Is(err, registry.ErrClosed)
}

func (s *issuerSnapshot) selectNative(ctx context.Context, req registry.Selection, opts provisioner.SignOptions) (*nativeRoute, error) {
	x := s.lists
	q, err := x.store.LoadProposal(s.revision.Candidate)
	if err != nil {
		return nil, err
	}
	// The CSR confirmation does not cover caller-controlled template or
	// lifetime overrides. Fixed bindings retain them only without a selector.
	binding, err := q.ResolveBinding(req.Protocol, req.Provisioner, req.Principal)
	if err != nil {
		return nil, err
	}
	if (binding.Fixed == uuid.Nil || req.GroupSelector != nil) && (opts.TemplateData != nil || !opts.NotBefore.IsZero() || !opts.NotAfter.IsZero()) {
		return nil, registry.ErrInvalid
	}
	expected, err := x.store.PreviewIssuer(s.revision, req)
	if err != nil {
		return nil, err
	}
	as, err := x.guard.AssignIssuer(ctx, x.store, s.revision, req)
	if err != nil {
		return nil, err
	}
	// This adapter cannot reconstruct a prior certificate policy from its
	// digest alone. Preserve the assignment and never substitute a new one.
	if as.Revision != s.revision || as != expected {
		return nil, registry.ErrConflict
	}
	return s.nativeRoute(q, as)
}

func (s *issuerSnapshot) nativeRoute(q registry.Proposal, as registry.Assignment) (*nativeRoute, error) {
	x := s.lists
	for _, v := range q.Spec.Issuers {
		if v.Path != as.Path {
			continue
		}
		r := &nativeRoute{assignment: as, snap: s, spec: v, profile: v.Profile.Name}
		switch r.profile {
		case "RSA", "Ed25519", "ECDSA":
			r.profile = "classic"
		default:
			if !capability.IsMLDSA(r.profile) && !capability.IsComposite(r.profile) && !capability.IsSLH(r.profile) {
				return nil, registry.ErrConflict
			}
		}
		if v.CRLScope != (registry.Digest{}) {
			h, err := x.store.CRLStatus(v.CRLScope)
			if err != nil || h.Policy.Owner != v.Path {
				return nil, registry.ErrConflict
			}
			r.point = h.Policy.IDP
		}
		return r, nil
	}
	return nil, registry.ErrConflict
}

func (r *nativeRoute) authorize(req registry.Selection, csr *x509.CertificateRequest, leaf *x509.Certificate) (registry.Authorization, error) {
	var empty registry.Authorization
	_, alg, err := decision.ParseSigningKey(csr.RawSubjectPublicKeyInfo)
	mask, ok := decision.ExtendedUsages(leaf.ExtKeyUsage)
	if err != nil || !ok || len(leaf.UnknownExtKeyUsage) != 0 {
		return empty, registry.ErrInvalid
	}
	scope := decision.Scope{
		Protocol: decision.Native, Provisioner: req.Provisioner, Population: r.assignment.EffectivePopulation(), Generation: r.spec.Path.Generation,
		Signer: r.spec.Profile, Subject: decision.Profile{Algorithm: alg, Usage: leaf.KeyUsage, Extended: mask},
	}
	policy, ok := r.snap.certificates[scope]
	if !ok {
		return empty, registry.ErrConflict
	}
	facts := decision.Request{
		Scope: scope, Intent: decision.Issue, Proof: decision.SignedRequest,
		Authorized: true, State: r.spec.State, SigningReady: true, LeafReady: true,
		SignerKey: decision.Clear, Key: decision.Clear, Now: r.snap.lists.store.PopulationTime(),
	}
	if !decision.Evaluate(facts, policy).Allowed() {
		return empty, registry.ErrConflict
	}
	profile, err := nativeDigest("profile", scope)
	if err != nil {
		return empty, err
	}
	proof, err := nativeDigest("proof", req.Intent, req.Principal, req.RequestHash, req.SignedCSRHash, req.SignedSelector)
	if err != nil {
		return empty, err
	}
	publication := r.spec.CRLScope
	if publication == (registry.Digest{}) {
		publication, err = nativeDigest("no-crl", r.spec.Path)
		if err != nil {
			return empty, err
		}
	}
	return registry.Authorization{
		Original: registry.Request{
			Assignment: r.assignment, CSRHash: req.CSRHash,
			Protocol: registry.Native, Operation: registry.Issue, Intent: req.Intent, Principal: req.Principal,
			Provisioner: sha256.Sum256([]byte(req.Provisioner)), RequestHash: req.RequestHash,
			Profile: profile, Proof: proof, Publication: publication, Revision: r.snap.revision.Number, Path: r.spec.Path,
		},
		Facts: facts, Initial: policy, Current: policy,
	}, nil
}

func (r *nativeRoute) chain(result registry.Result) ([]*x509.Certificate, error) {
	path, err := r.snap.lists.store.LoadPath(r.assignment.Path)
	if err != nil || len(path.DER) == 0 || result.ID == uuid.Nil || result.Fingerprint != sha256.Sum256(result.Leaf) {
		return nil, registry.ErrStore
	}
	leaf, err := composite.ParseMixedCertificate(result.Leaf, issuerDERLimits)
	if err != nil {
		return nil, registry.ErrStore
	}
	chain := []*x509.Certificate{leaf}
	for i := len(path.DER) - 1; i >= 0; i-- {
		parent, err := composite.ParseMixedCertificate(path.DER[i], issuerDERLimits)
		if err != nil || !bytes.Equal(leaf.RawIssuer, parent.RawSubject) || composite.CheckMixedIssuer(leaf.Raw, parent.Raw, issuerDERLimits) != nil {
			return nil, registry.ErrStore
		}
		if i > 0 || len(path.DER) == 1 {
			chain = append(chain, parent)
		}
		leaf = parent
	}
	return chain, nil
}
