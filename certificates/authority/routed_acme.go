// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// ACMEOrderBinding is the immutable core of an authenticated, stored order.
// It is not a client-selectable issuer. The ACME adapter must prove this core
// again in the order transaction immediately before committing its one-use
// signing claim.
type ACMEOrderBinding struct {
	Assignment                        registry.Assignment
	OrderID, AccountID, ProvisionerID string
	InitialPolicyDigest               [32]byte
}

// PreparedACMEIssuer retains the order's issuer and initial policy while
// checking the current revision. Preparation grants no signing right.
// Stop or reprepare when the revision changes; never change the order binding.
type PreparedACMEIssuer struct {
	authority          *Authority
	route              nativeRoute
	binding            ACMEOrderBinding
	initial            map[decision.Scope]decision.Policy
	initialProvisioner *provisioner.ACMEOrderPolicy
	issuer             [32]byte
	metadata           []byte
}

// ACMEFinalizationCheck rechecks the account, order, authorizations, exact
// rendered identifiers and replacement link, then classifies using the
// registry. Inputs are read-only. The callback must not invoke a signer.
type ACMEFinalizationCheck func(*registry.Store, *x509.Certificate, registry.Authorization) (registry.Authorization, error)

func validACMEBindingText(v string) bool {
	return v != "" && len(v) <= 255 && utf8.ValidString(v) &&
		strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

// PrepareACMEIssuer resolves only the generation fixed at newOrder. Both
// the initial and current policy documents are required. This call performs
// no signature, reservation, policy change or provider substitution.
func (a *Authority) PrepareACMEIssuer(ctx context.Context, binding ACMEOrderBinding, initialPolicyJSON []byte) (*PreparedACMEIssuer, error) {
	if ctx == nil || a == nil || !a.UsesIssuerRuntime() || a.mtcRole ||
		!binding.Assignment.Valid() || len(initialPolicyJSON) == 0 || len(initialPolicyJSON) > provisioner.MaxACMEOrderPolicyBytes ||
		!validACMEBindingText(binding.OrderID) ||
		!validACMEBindingText(binding.AccountID) || !validACMEBindingText(binding.ProvisionerID) {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if binding.InitialPolicyDigest != sha256.Sum256(initialPolicyJSON) {
		return nil, registry.ErrConflict
	}
	initialProvisioner, err := provisioner.ParseACMEOrderPolicy(initialPolicyJSON)
	if err != nil {
		return nil, err
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, ErrRevisionRequired
	}
	s := snap.lists.store
	as := binding.Assignment
	if as.Authority != s.AuthorityID() || as.Epoch != s.Epoch() || as.Revision.Number > snap.revision.Number {
		return nil, registry.ErrConflict
	}
	original, err := s.LoadProposal(as.Revision.Candidate)
	if err != nil {
		return nil, err
	}
	if original.Policy != as.Policy || original.Expected+1 != as.Revision.Number {
		return nil, registry.ErrConflict
	}
	principal := sha256.Sum256([]byte(binding.AccountID))
	initialBinding, err := original.ResolveBinding(registry.ACME, binding.ProvisionerID, principal)
	if err != nil || initialBinding.Fixed != as.Path.Generation || initialBinding.EffectivePopulation() != as.EffectivePopulation() {
		return nil, registry.ErrConflict
	}
	current, err := s.LoadProposal(snap.revision.Candidate)
	if err != nil {
		return nil, err
	}
	currentBinding, err := current.ResolveBinding(registry.ACME, binding.ProvisionerID, principal)
	if err != nil || currentBinding.EffectivePopulation() != as.EffectivePopulation() {
		return nil, registry.ErrConflict
	}
	route, err := snap.nativeRoute(current, as)
	if err != nil {
		return nil, err
	}
	policies, err := initialCertificatePolicies(s, as.Revision.Candidate)
	if err != nil {
		return nil, err
	}
	chain, err := s.LoadPath(as.Path)
	if err != nil || len(chain.DER) == 0 {
		return nil, registry.ErrStore
	}
	prov, err := a.LoadProvisionerByID(binding.ProvisionerID)
	if err != nil {
		return nil, err
	}
	active, ok := provisioner.AuthenticatedProvisioner(prov).(*provisioner.ACME)
	if !ok || active == nil || !a.activeX509Provisioner(active) {
		return nil, registry.ErrConflict
	}
	metadata, err := preauthorizedCertificateData(active)
	if err != nil {
		return nil, err
	}
	if err = snap.lists.checkPin(); err != nil {
		return nil, err
	}
	return &PreparedACMEIssuer{
		authority: a, route: *route, binding: binding, initial: policies,
		initialProvisioner: initialProvisioner,
		issuer:             sha256.Sum256(chain.DER[len(chain.DER)-1]), metadata: metadata,
	}, nil
}

func initialCertificatePolicies(s *registry.Store, candidate registry.Digest) (map[decision.Scope]decision.Policy, error) {
	raw, err := s.LoadPolicyDocument(candidate)
	if err != nil {
		return nil, err
	}
	var document IssuerPolicies
	if json.Unmarshal(raw, &document) != nil || len(document.Certificates) > registry.MaxPlanBindings {
		return nil, registry.ErrStore
	}
	encoded, err := json.Marshal(document)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, registry.ErrStore
	}
	rows := make(map[decision.Scope]decision.Policy, len(document.Certificates))
	for _, row := range document.Certificates {
		if _, exists := rows[row.Scope]; exists {
			return nil, registry.ErrStore
		}
		rows[row.Scope] = copyListPolicy(row)
	}
	return rows, nil
}

// IssuerFingerprint identifies the exact certificate to record in the
// finalization intent before dispatching any signing effect.
func (p *PreparedACMEIssuer) IssuerFingerprint() [32]byte {
	if p == nil {
		return [32]byte{}
	}
	return p.issuer
}

// CertificateData returns the public provisioner attribution to persist in
// the order intent before dispatch. The returned copy contains no credential
// and cannot mutate the prepared issuer.
func (p *PreparedACMEIssuer) CertificateData() []byte {
	if p == nil {
		return nil
	}
	return bytes.Clone(p.metadata)
}

// Sign applies the regular provisioner, template and webhook controls with
// the bound issuer, then reserves and signs through the guarded catalog.
// BeforeSign must commit the order's single-use claim; AfterSign must persist
// the exact result before public delivery. On any error reconcile the original
// order. A second invocation never grants a second effect for that order.
func (p *PreparedACMEIssuer) Sign(ctx context.Context, der []byte, opts provisioner.SignOptions,
	cb PreauthorizedSignCallbacks, check ACMEFinalizationCheck, extra ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if p == nil || p.authority == nil || ctx == nil || cb.BeforeSign == nil || cb.AfterSign == nil ||
		cb.IssuerFingerprint != p.issuer || len(der) == 0 || len(der) > issuerDERLimits.MaxBytes ||
		cb.CSRHash != sha256.Sum256(der) || check == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	serial, ok := new(big.Int).SetString(cb.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 || serial.String() != cb.Serial {
		return nil, registry.ErrInvalid
	}
	request, err := casapi.ParseSignatureRequest(bytes.Clone(der), issuerDERLimits)
	if err != nil {
		return nil, err
	}
	csr, err := request.SignatureProjection()
	if err != nil {
		return nil, err
	}
	permanent := ""
	for _, option := range extra {
		if attestation, ok := option.(provisioner.AttestationData); ok {
			if permanent != "" || attestation.PermanentIdentifier == "" {
				return nil, registry.ErrInvalid
			}
			permanent = attestation.PermanentIdentifier
		}
	}
	a := p.authority
	if a.config == nil || a.config.AuthorityConfig == nil || a.config.AuthorityConfig.Backdate == nil {
		return nil, registry.ErrInvalid
	}
	// The renderer uses the authority's backdate, never the caller's value.
	// Apply that same trusted allowance when checking the original policy
	// against the rendered validity interval.
	initialOptions := opts
	initialOptions.Backdate = a.config.AuthorityConfig.Backdate.Duration
	route := p.route
	route.request = request
	issue := func(leaf *x509.Certificate, prov provisioner.Interface, _ *casapi.ProvisionerInfo) ([]*x509.Certificate, error) {
		active, ok := provisioner.AuthenticatedProvisioner(prov).(*provisioner.ACME)
		if !ok || active == nil || active.GetID() != p.binding.ProvisionerID || !a.activeX509Provisioner(active) ||
			leaf.SerialNumber != nil && leaf.SerialNumber.Cmp(serial) != 0 {
			return nil, registry.ErrConflict
		}
		if err := p.initialProvisioner.CheckSignedCertificate(route.profile, leaf, initialOptions); err != nil {
			return nil, errs.ForbiddenErr(err, "initial ACME provisioner policy refused certificate")
		}
		leaf.SerialNumber = serial
		metadata, err := preauthorizedCertificateData(prov)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(metadata, p.metadata) {
			return nil, registry.ErrConflict
		}
		auth, err := p.authorization(csr, leaf)
		if err != nil {
			return nil, err
		}
		x := route.snap.lists
		classify := func(grant registry.Authorization) (registry.Authorization, error) {
			return check(x.store, leaf, grant)
		}
		dispatch := func(ctx context.Context, maxLeaf, maxTotal int) error {
			if cb.CheckSize != nil {
				if err := cb.CheckSize(maxLeaf, maxTotal); err != nil {
					return err
				}
			}
			return cb.BeforeSign(ctx)
		}
		var result registry.Result
		if permanent == "" {
			result, err = x.signers.IssueACME(ctx, x.guard, x.store, route.snap.revision, auth, der, leaf, classify, dispatch)
		} else {
			result, err = x.signers.IssueACMEAttested(ctx, x.guard, x.store, route.snap.revision, auth, der, leaf, permanent, classify, dispatch)
		}
		if err != nil {
			return nil, err
		}
		chain, err := route.chain(result)
		if err != nil {
			return nil, err
		}
		encoded := make([][]byte, len(chain))
		for i, cert := range chain {
			encoded[i] = bytes.Clone(cert.Raw)
		}
		durable, cancel := a.preauthorizedResultContext(ctx)
		defer cancel()
		if err = cb.AfterSign(durable, encoded, metadata); err != nil {
			return nil, err
		}
		return chain, nil
	}
	chain, prov, err := a.renderX509(ctx, csr, opts, &route, issue, extra...)
	a.meter.X509Signed(chain, prov, err)
	return chain, err
}

func (p *PreparedACMEIssuer) authorization(csr *x509.CertificateRequest, leaf *x509.Certificate) (registry.Authorization, error) {
	var empty registry.Authorization
	_, alg, err := decision.ParseSigningKey(csr.RawSubjectPublicKeyInfo)
	if err != nil {
		return empty, err
	}
	return p.subjectAuthorization(sha256.Sum256(csr.Raw), decision.OrderAndCSR, alg, leaf)
}

func (p *PreparedACMEIssuer) subjectAuthorization(csrHash [32]byte, possession decision.Proof, alg decision.Algorithm, leaf *x509.Certificate) (registry.Authorization, error) {
	var empty registry.Authorization
	mask, ok := decision.ExtendedUsages(leaf.ExtKeyUsage)
	if !ok || len(leaf.UnknownExtKeyUsage) != 0 {
		return empty, registry.ErrInvalid
	}
	r := &p.route
	b := p.binding
	scope := decision.Scope{
		Protocol: decision.ACME, Provisioner: b.ProvisionerID, Population: r.assignment.EffectivePopulation(), Generation: r.spec.Path.Generation,
		Signer: r.spec.Profile, Subject: decision.Profile{Algorithm: alg, Usage: leaf.KeyUsage, Extended: mask},
	}
	first, initialOK := p.initial[scope]
	current, currentOK := r.snap.certificates[scope]
	if !initialOK || !currentOK {
		return empty, registry.ErrConflict
	}
	profile, err := nativeDigest("acme-profile", scope)
	if err != nil {
		return empty, err
	}
	requestHash, err := b.RequestDigest(csrHash)
	if err != nil {
		return empty, err
	}
	proof, err := nativeDigest("acme-proof", b.OrderID, b.AccountID, csrHash)
	if possession == decision.OrderAndKEM {
		proof, err = nativeDigest("acme-kem-proof", b.OrderID, b.AccountID, sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	}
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
	account := sha256.Sum256([]byte(b.AccountID))
	order := sha256.Sum256([]byte(b.OrderID))
	return registry.Authorization{
		Original: registry.Request{
			Assignment: b.Assignment, CSRHash: csrHash, Protocol: registry.ACME,
			Intent: order, Principal: account, Account: account, Order: order,
			Provisioner: sha256.Sum256([]byte(b.ProvisionerID)), RequestHash: requestHash,
			Profile: profile, Proof: proof, Publication: publication, Revision: r.snap.revision.Number, Path: r.spec.Path,
		},
		Facts: decision.Request{
			Scope: scope, Proof: possession, Account: b.AccountID, Authorized: true,
			State: r.spec.State, SigningReady: true, LeafReady: true,
			SignerKey: decision.Clear, Key: decision.Clear, Now: time.Now().UTC(),
		},
		Initial: first, Current: current,
	}, nil
}

// RequestDigest binds the exact CSR hash to every immutable order fact,
// including the original public provisioner constraints.
func (b ACMEOrderBinding) RequestDigest(csrHash [32]byte) (registry.Digest, error) {
	return nativeDigest("acme-request", b, csrHash)
}
