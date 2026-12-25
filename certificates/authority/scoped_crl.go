// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// ListPolicy binds an independently authorized publication to the registered
// scope. Every historical location must be served by the selected listener.
type ListPolicy struct {
	Scope  registry.Digest
	Policy decision.Policy
}

// ReadList observes one exact configured location through a trusted local
// distribution adapter. Implementations must honor cancellation and bound
// DER size. Never follow redirects or dereference a URL supplied by a peer.
type ReadList func(context.Context, string) ([]byte, error)

// ScopedLists owns immutable publication rules. The embedding authority
// retains ownership of its guard, catalog and store until all requests stop.
// Every publication rechecks the revision, actual owner and allowed state.
type ScopedLists struct {
	pinned      registry.Revision
	preparation *publicationSetup
	store       *registry.Store
	guard       *registry.Guard
	signers     *issuers.Catalog
	rules       map[registry.Digest]decision.Policy
	order       []registry.Digest
	grants      map[revocationKey]RevocationGrant
	lifetime    time.Duration
	read        ReadList
}

// NewScopedLists constructs the local multi-issuer service. lifetime is
// the validity of each list, in whole seconds. No URL is contacted here.
// Readback is mandatory, including for the original single-issuer URL.
func NewScopedLists(s *registry.Store, g *registry.Guard, keys *issuers.Catalog, policies []ListPolicy, grants []RevocationGrant, lifetime time.Duration, read ReadList) (*ScopedLists, error) {
	return newScopedLists(s, g, keys, policies, grants, lifetime, read, nil)
}

func newScopedLists(s *registry.Store, g *registry.Guard, keys *issuers.Catalog, policies []ListPolicy, grants []RevocationGrant, lifetime time.Duration, read ReadList, setup *publicationSetup) (*ScopedLists, error) {
	if s == nil || g == nil || keys == nil || len(policies) == 0 && setup == nil || len(policies) > registry.MaxPlanIssuers ||
		len(grants) > registry.MaxPlanBindings || lifetime <= 0 || lifetime%time.Second != 0 || read == nil && setup == nil {
		return nil, registry.ErrInvalid
	}
	x := &ScopedLists{preparation: setup, store: s, guard: g, signers: keys, lifetime: lifetime, read: read,
		rules: make(map[registry.Digest]decision.Policy), grants: make(map[revocationKey]RevocationGrant)}
	for _, rule := range policies {
		if _, ok := x.rules[rule.Scope]; ok {
			return nil, registry.ErrConflict
		}
		h, err := x.status(rule.Scope)
		if err != nil {
			return nil, err
		}
		profile, err := keys.SignerProfile(h.Policy.Owner.Generation)
		if err != nil {
			return nil, err
		}
		want := decision.Scope{Protocol: decision.Publisher, Generation: h.Policy.Owner.Generation, Signer: profile, Provisioner: "crl", Population: "all"}
		if rule.Policy.Scope != want {
			return nil, registry.ErrInvalid
		}
		for _, raw := range locations(h.Policy) {
			if err := x.checkLocation(rule.Scope, raw); err != nil {
				return nil, err
			}
		}
		x.rules[rule.Scope] = copyListPolicy(rule.Policy)
		x.order = append(x.order, rule.Scope)
	}
	for _, grant := range grants {
		if err := x.addGrant(grant); err != nil {
			return nil, err
		}
	}
	return x, nil
}

func listRoute(path string) bool {
	path = strings.TrimPrefix(path, "/1.0")
	if path == "/crl" {
		return true
	}
	name, ok := strings.CutPrefix(path, "/crl/")
	return ok && name != "" && !strings.Contains(name, "/")
}

func locations(p registry.CRLScope) []string {
	return append([]string{p.IDP}, p.Aliases...)
}

func copyListPolicy(p decision.Policy) decision.Policy {
	if p.Exception != nil {
		v := *p.Exception
		p.Exception = &v
	}
	return p
}

// WithScopedLists selects registry-backed revocation and publication for
// this authority. A global CRL can no longer be read, generated or used as
// a fallback. The caller provides authenticated policies before startup.
func WithScopedLists(lists *ScopedLists) Option {
	return func(a *Authority) error {
		if lists == nil || len(lists.rules) == 0 || a.hasScopedLists() || a.mtcRole {
			return registry.ErrInvalid
		}
		a.scopedLists = lists
		return nil
	}
}

// ScopedLists reports the selected service. A nil service denotes the
// original single-issuer configuration and does not serve qualified URLs.
func (a *Authority) ScopedLists() *ScopedLists {
	if a.issuerRuntime != nil {
		if snap := a.issuerRuntime.snapshot(); snap != nil {
			return snap.lists
		}
		return nil
	}
	return a.scopedLists
}

// Distribution selects by exact, registered absolute location. The bytes
// may be staged for readback. Their visibility does not prove confirmation.
func (x *ScopedLists) Distribution(raw string) ([]byte, error) {
	ref, err := x.store.CRLForURL(raw)
	if err != nil {
		return nil, err
	}
	if _, ok := x.rules[ref]; !ok {
		return nil, registry.ErrMissing
	}
	return x.guard.DistributionCRL(x.store, raw)
}

func (x *ScopedLists) authorization(ref registry.Digest, h registry.CRLStatus) (registry.PublicationAuthorization, error) {
	var a registry.PublicationAuthorization
	p, ok := x.rules[ref]
	if !ok || h.Policy.Owner.Generation != p.Scope.Generation {
		return a, registry.ErrConflict
	}
	rev, err := x.revision()
	if err != nil {
		return a, err
	}
	id := h.Policy.Owner.Generation
	state, err := x.publicationState(ref, id, &a)
	if err != nil {
		return a, err
	}
	provider, err := x.signers.ProviderID(id)
	if err != nil {
		return a, err
	}
	a.Provider = provider
	a.Policy = copyListPolicy(p)
	a.Facts = decision.Request{Scope: p.Scope, Authorized: true, Proof: decision.AuthorizedPublication,
		Intent: decision.PublishCRL, State: state, SigningReady: true, SignerKey: decision.Clear}
	if h.Pending != nil {
		if h.Staged == (registry.Digest{}) {
			return a, registry.ErrUncertain
		}
		a.Reservation = *h.Pending
		if a.Reservation.Revision != rev.Number || a.Reservation.Epoch != x.store.Epoch() {
			return a, registry.ErrConflict
		}
		return a, nil
	}
	num, err := h.NextNumber()
	if err != nil {
		return a, err
	}
	producer, err := uuid.NewRandom()
	if err != nil {
		return a, registry.ErrStore
	}
	a.Reservation = registry.CRLReservation{Scope: ref, Owner: h.Policy.Owner, Term: h.Term, Epoch: x.store.Epoch(),
		Revision: rev.Number, Producer: producer, Number: num, Sequence: h.Sequence, Decisions: h.Decisions}
	return a, nil
}

// Publish performs a single signing attempt or resumes the readback of
// already staged bytes. Never retries an uncertain signature. A concurrent
// revocation outside the reserved prefix remains due for the next list.
func (x *ScopedLists) Publish(ctx context.Context, ref registry.Digest) error {
	if ctx == nil {
		return registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Rechecking after the proposed list expires cannot prove freshness.
	ctx, cancel := context.WithTimeout(ctx, x.lifetime)
	defer cancel()
	h, err := x.status(ref)
	if err != nil {
		return err
	}
	a, err := x.authorization(ref, h)
	if err != nil {
		return fmt.Errorf("CRL authority selection: %w", err)
	}
	expected := h.Staged
	if h.Pending == nil {
		at := time.Now().UTC().Truncate(time.Second)
		a.Reservation, expected, err = x.signers.SignCRL(ctx, x.guard, x.store, a, at, at.Add(x.lifetime))
		if err != nil {
			return fmt.Errorf("CRL signing or storage: %w", err)
		}
	}
	seen := make(map[string][]byte)
	var first []byte
	for _, raw := range locations(h.Policy) {
		if err := ctx.Err(); err != nil {
			return err
		}
		var der []byte
		if h.Phase == registry.CRLRepublishing || x.preparation != nil {
			// Before activation or during recovery only the local owner may
			// observe the new candidate. Ordinary distribution remains shut.
			der, err = x.guard.ReadbackCRL(x.store, a, raw)
		} else {
			der, err = x.read(ctx, raw)
		}
		if err != nil {
			// Report the uncertainty and preserve cancellation without
			// exposing adapter errors that may contain a private URL.
			cause := registry.ErrUncertain
			for _, safe := range []error{context.Canceled, context.DeadlineExceeded, registry.ErrStore} {
				if errors.Is(err, safe) {
					cause = errors.Join(cause, safe)
				}
			}
			return fmt.Errorf("CRL readback unavailable: %w", cause)
		}
		if len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes || sha256.Sum256(der) != expected {
			return registry.ErrConflict
		}
		if first == nil {
			first = bytes.Clone(der)
		}
		if !bytes.Equal(first, der) {
			return registry.ErrConflict
		}
		seen[raw] = first
	}
	if err := x.guard.ConfirmCRL(ctx, x.store, a, seen); err != nil {
		return fmt.Errorf("CRL confirmation: %w", err)
	}
	return nil
}

// Refresh examines every independent population. force requests a new
// list even if it is current. A failure never redirects to a different
// population. Reopening after a crash resumes a staged list first.
func (x *ScopedLists) Refresh(ctx context.Context, force bool) error {
	if ctx == nil {
		return registry.ErrInvalid
	}
	var failures []error
	for _, ref := range x.order {
		// Prepared issuers have no live publication mandate.
		if x.pinned.Number != 0 && x.preparation == nil {
			state, err := x.store.IssuerState(x.rules[ref].Scope.Generation)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if state == decision.Prepared {
				continue
			}
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		h, err := x.status(ref)
		if err == nil && !force && h.Pending == nil && h.Phase == registry.CRLOpen &&
			h.Sequence == h.Published.Covered {
			evidence := x.store.CheckPublicationEvidence(ref)
			if evidence == nil {
				continue
			}
			if errors.Is(evidence, registry.ErrStore) {
				failures = append(failures, evidence)
				continue
			}
		}
		if err == nil {
			err = x.Publish(ctx, ref)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
