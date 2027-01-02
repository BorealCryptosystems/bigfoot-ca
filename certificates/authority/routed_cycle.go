// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// RenewRoutedPeer renews the actual holder from the server's verified TLS
// state. A nil CSR means renewal. A non-nil CSR must prove a fresh key of
// an authorized profile. Only the CA policy can redirect this operation.
// The caller must pass the unmodified state of this request's connection.
// A nonzero ID on failure requires reconciliation, never a second signature.
func (a *Authority) RenewRoutedPeer(ctx context.Context, state *tls.ConnectionState, csr []byte) ([]*x509.Certificate, uuid.UUID, error) {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil ||
		len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil ||
		!bytes.Equal(state.PeerCertificates[0].Raw, state.VerifiedChains[0][0].Raw) {
		return nil, uuid.Nil, errs.Forbidden("verified certificate required")
	}
	// Reparse the exact authenticated bytes. A resumed connection does not
	// extend validity. Grace requires an independent, valid holder proof.
	leaf, err := composite.ParseMixedCertificate(state.PeerCertificates[0].Raw, issuerDERLimits)
	now := time.Now().UTC()
	if err != nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, uuid.Nil, errs.Forbidden("verified certificate required")
	}
	return a.renewRouted(ctx, leaf, csr, "tls", nil)
}

// Every proof adapter enters here with an authenticated public leaf.
// consume commits any single-use proof after the holder, policy and CSR
// checks, but before the first possible signature.
func (a *Authority) renewRouted(ctx context.Context, old *x509.Certificate, csr []byte, proofKind string, consume func() error) ([]*x509.Certificate, uuid.UUID, error) {
	denied := errs.Forbidden("certificate renewal refused")
	if !a.UsesIssuerRuntime() || a.mtcRole || ctx == nil || old == nil || old.IsCA || a.config == nil || a.config.AuthorityConfig == nil || a.config.AuthorityConfig.Backdate == nil || a.db == nil {
		return nil, uuid.Nil, denied
	}
	if err := ctx.Err(); err != nil {
		return nil, uuid.Nil, err
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, uuid.Nil, ErrRevisionRequired
	}
	x := snap.lists
	prior, err := x.store.ByLeaf(old.Raw)
	if err != nil || prior.Request.Protocol != registry.Native {
		return nil, uuid.Nil, denied
	}
	profile, signer, err := x.store.IssuedProfiles(prior.ID)
	if err != nil {
		return nil, uuid.Nil, denied
	}
	if _, err = x.store.Revocation(prior.ID); !errors.Is(err, registry.ErrMissing) {
		return nil, uuid.Nil, denied
	}
	q, prov, err := a.successorProvisioner(snap, prior)
	if err != nil || prov.AuthorizeRenew(ctx, old) != nil {
		return nil, uuid.Nil, denied
	}
	originalScope := decision.Scope{
		Generation: prior.Request.Path.Generation, Protocol: decision.Native, Provisioner: prov.GetID(),
		Population: prior.Request.Assignment.EffectivePopulation(), Subject: profile, Signer: signer,
	}
	originalID, err := nativeDigest("profile", originalScope)
	if err != nil || originalID != prior.Request.Profile {
		return nil, uuid.Nil, denied
	}
	op := registry.Renew
	if csr != nil {
		op = registry.Rekey
	}
	expected, err := x.store.PreviewSuccessor(snap.revision, prior.ID, op)
	if err != nil {
		return nil, uuid.Nil, routedRefusal(err, denied)
	}
	route, err := snap.nativeRoute(q, expected)
	if err != nil {
		return nil, uuid.Nil, denied
	}
	now := x.store.PopulationTime()
	leaf, auth, err := a.successorRequest(route, prov, prior, old, profile, csr, proofKind, now)
	if err != nil {
		return nil, uuid.Nil, routedRefusal(err, denied)
	}
	if !a.activeX509Provisioner(prov) {
		return nil, uuid.Nil, denied
	}
	if consume != nil {
		if err = consume(); err != nil {
			return nil, uuid.Nil, errs.Unauthorized("holder proof unavailable")
		}
	}
	r := &auth.Original
	req := registry.Selection{
		Protocol: registry.Native, Provisioner: prov.GetID(), Intent: r.Intent, Principal: r.Principal,
		RequestHash: r.RequestHash, CSRHash: r.CSRHash,
	}
	assigned, err := x.guard.AssignSuccessor(ctx, x.store, snap.revision, prior.ID, r.Operation, req)
	if err != nil || assigned != route.assignment {
		return nil, uuid.Nil, denied
	}
	result, err := x.signers.IssueNative(ctx, x.guard, x.store, snap.revision, auth, csr, leaf)
	var chain []*x509.Certificate
	if err == nil {
		chain, err = route.chain(result)
	}
	if err != nil {
		if result.ID != uuid.Nil || issuanceUnavailable(err) {
			return nil, result.ID, errs.New(http.StatusServiceUnavailable, "issuance outcome requires reconciliation")
		}
		return nil, uuid.Nil, routedRefusal(err, denied)
	}
	return chain, result.ID, nil
}

// The credential is resolved independently of the proposed successor. Its
// historical certificate and issuer remain authoritative for holder checks.
func (a *Authority) successorProvisioner(s *issuerSnapshot, prior registry.Reservation) (registry.Proposal, provisioner.Interface, error) {
	store := s.lists.store
	q, err := store.LoadProposal(s.revision.Candidate)
	if err != nil {
		return registry.Proposal{}, nil, err
	}
	var name string
	for _, b := range q.Spec.Bindings {
		if b.Protocol == registry.Native && sha256.Sum256([]byte(b.Provisioner)) == prior.Request.Provisioner {
			if name != "" && name != b.Provisioner {
				return registry.Proposal{}, nil, registry.ErrConflict
			}
			name = b.Provisioner
		}
	}
	if name == "" {
		return registry.Proposal{}, nil, registry.ErrConflict
	}
	prov, err := a.LoadProvisionerByID(name)
	if err != nil || !a.activeX509Provisioner(prov) {
		return registry.Proposal{}, nil, registry.ErrConflict
	}
	return q, prov, nil
}

func (a *Authority) successorRequest(route *nativeRoute, prov provisioner.Interface, previous registry.Reservation, old *x509.Certificate,
	profile decision.Profile, csr []byte, proofKind string, now time.Time) (*x509.Certificate, registry.Authorization, error) {
	var empty registry.Authorization
	initial := previous.Request
	target := old.RawSubjectPublicKeyInfo
	op, proof := decision.Renew, decision.Holder
	var csrHash registry.Digest
	public := old.PublicKey
	algorithm := old.PublicKeyAlgorithm
	if csr != nil {
		req, err := casapi.ParseSignatureRequest(csr, issuerDERLimits)
		if err != nil {
			return nil, empty, registry.ErrInvalid
		}
		parsed, err := req.SignatureProjection()
		if err != nil {
			return nil, empty, registry.ErrInvalid
		}
		target, public = parsed.RawSubjectPublicKeyInfo, parsed.PublicKey
		algorithm = parsed.PublicKeyAlgorithm
		op, proof = decision.Rekey, decision.HolderAndNewKey
		csrHash = sha256.Sum256(csr)
	}
	_, alg, err := decision.ParseSigningKey(target)
	if err != nil {
		return nil, empty, registry.ErrInvalid
	}
	if a.authorizeSignatureSubject(route.profile, public, prov) != nil {
		return nil, empty, registry.ErrConflict
	}
	previousKey, err := identity.ParseSPKI(initial.SPKI)
	if err != nil {
		return nil, empty, err
	}
	key, err := identity.ParseSPKI(target)
	if err != nil {
		return nil, empty, err
	}
	relation, err := decision.CompareSubjectKeys(previousKey, key)
	if err != nil {
		return nil, empty, err
	}
	targetProfile := profile
	targetProfile.Algorithm = alg
	scope := decision.Scope{
		Generation: route.spec.Path.Generation, Protocol: decision.Native, Provisioner: prov.GetID(),
		Population: route.assignment.EffectivePopulation(), Subject: targetProfile, Signer: route.spec.Profile,
	}
	policy, ok := route.snap.certificates[scope]
	if !ok {
		return nil, empty, registry.ErrConflict
	}
	profileID, err := nativeDigest("profile", scope)
	if err != nil {
		return nil, empty, registry.ErrConflict
	}
	facts := decision.Request{
		Authorized: true, Scope: scope, State: route.spec.State, Intent: op, Proof: proof,
		SigningReady: true, LeafReady: true, SignerKey: decision.Clear, Key: decision.Clear, Now: now,
		Previous: &decision.Predecessor{
			Link: decision.NativeLink, Provisioner: prov.GetID(), Generation: initial.Path.Generation,
			Subject: profile, Relation: relation, Key: decision.Clear, Status: decision.Current,
			NotBefore: old.NotBefore, NotAfter: old.NotAfter,
		},
	}
	leaf, err := a.successorTemplate(old, route, now)
	if err != nil {
		return nil, empty, err
	}
	leaf.PublicKey = public
	leaf.PublicKeyAlgorithm = algorithm
	if a.isAllowedToSignX509Certificate(leaf) != nil || a.checkRenderedProfile(route.profile, prov, renewalOperation(csr != nil), leaf, true) != nil {
		return nil, empty, registry.ErrConflict
	}
	request, err := nativeDigest("successor", previous.ID, op, csrHash, initial.Principal)
	if err != nil {
		return nil, empty, err
	}
	binding, err := nativeDigest("holder", proofKind, request, sha256.Sum256(old.Raw))
	if err != nil {
		return nil, empty, err
	}
	publication := route.spec.CRLScope
	if publication == (registry.Digest{}) {
		publication, err = nativeDigest("no-crl", route.spec.Path)
		if err != nil {
			return nil, empty, err
		}
	}
	r := registry.Request{
		Assignment: route.assignment, Protocol: registry.Native, Operation: registry.Operation(op),
		Intent: request, Principal: initial.Principal, Provisioner: initial.Provisioner,
		RequestHash: request, CSRHash: csrHash, Profile: profileID, Proof: binding,
		Previous: previous.ID, Path: route.spec.Path, Revision: route.snap.revision.Number, Publication: publication,
	}
	auth := registry.Authorization{Original: r, Facts: facts, Initial: policy, Current: policy}
	leaf.NotAfter, err = route.snap.lists.store.CheckPopulation(auth, leaf.NotBefore, leaf.NotAfter, now)
	if err != nil {
		return nil, empty, err
	}
	return leaf, auth, nil
}

func (a *Authority) successorTemplate(old *x509.Certificate, route *nativeRoute, now time.Time) (*x509.Certificate, error) {
	backdate := a.config.AuthorityConfig.Backdate.Duration
	duration := old.NotAfter.Sub(old.NotBefore)
	if backdate < 0 || duration <= backdate || len(old.UnhandledCriticalExtensions) != 0 {
		return nil, registry.ErrInvalid
	}
	leaf := &x509.Certificate{
		Subject: old.Subject, RawSubject: old.RawSubject, DNSNames: old.DNSNames, EmailAddresses: old.EmailAddresses,
		IPAddresses: old.IPAddresses, URIs: old.URIs, KeyUsage: old.KeyUsage, ExtKeyUsage: old.ExtKeyUsage,
		PublicKeyAlgorithm: old.PublicKeyAlgorithm, BasicConstraintsValid: old.BasicConstraintsValid,
		NotBefore: now.Add(-backdate).Truncate(time.Second),
	}
	leaf.NotAfter = leaf.NotBefore.Add(duration)
	for _, ext := range old.Extensions {
		if ext.Id.Equal(oidAuthorityKeyIdentifier) || ext.Id.Equal(oidSubjectKeyIdentifier) || ext.Id.Equal([]int{2, 5, 29, 31}) {
			continue
		}
		leaf.ExtraExtensions = append(leaf.ExtraExtensions, ext)
	}
	if err := route.distributionPoint(leaf); err != nil {
		return nil, err
	}
	return leaf, nil
}
