// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func (a *Authority) raObject(b RABinding) (*ScopedLists, registry.Reservation, error) {
	var zero registry.Reservation
	if a == nil || a.config == nil || a.config.RAOperations == nil || !b.Assignment.Valid() {
		return nil, zero, registry.ErrInvalid
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, zero, ErrRevisionRequired
	}
	x := snap.lists
	name := a.config.RAOperations.Provisioner
	if b.Assignment.Authority != x.store.AuthorityID() || b.Assignment.Epoch != x.store.Epoch() || b.Assignment.Authority.String() != a.config.AuthorityConfig.AuthorityID {
		return nil, zero, registry.ErrConflict
	}
	v, err := x.store.ByIntent(registry.RA, b.Intent, b.Principal)
	if err != nil {
		return nil, zero, err
	}
	r := v.Request
	if r.Assignment != b.Assignment || r.Path != b.Assignment.Path || r.Protocol != registry.RA || r.Operation != registry.Issue ||
		r.RequestHash != b.Request || r.CSRHash != b.CSR || r.Principal != b.Principal || r.Intent != b.Intent || r.Provisioner != sha256.Sum256([]byte(name)) {
		return nil, zero, registry.ErrConflict
	}
	return x, v, nil
}

// RAResult is internal, verified evidence for an owner of the independent
// journal. Readback never invokes a signing key. Recovery may record the
// first release only through the normal guard, before admitting traffic.
type RAResult struct {
	Chain          [][]byte
	SPKI, Metadata []byte
}

func (a *Authority) ReadRAResult(ctx context.Context, b RABinding, recoverDelivery bool) (RAResult, error) {
	var empty RAResult
	x, v, err := a.raObject(b)
	if err != nil {
		return empty, err
	}
	obs, err := x.guard.Observe(x.store, v.ID)
	if err != nil {
		return empty, err
	}
	if obs.State != registry.EffectIssued {
		return empty, registry.ErrUncertain
	}
	var result registry.Result
	switch {
	case obs.Delivery == registry.DeliveryRecorded:
		result, err = x.store.Receipt(v.ID)
	case recoverDelivery && obs.Delivery == registry.DeliveryPending:
		result, err = x.guard.Deliver(ctx, x.store, v.ID, b.Principal)
	default:
		return empty, registry.ErrUncertain
	}
	if err != nil || obs.Fingerprint != result.Fingerprint {
		return empty, registry.ErrStore
	}
	route := nativeRoute{snap: &issuerSnapshot{lists: x}, assignment: b.Assignment}
	chain, err := route.chain(result)
	if err != nil {
		return empty, err
	}
	a.adminMutex.RLock()
	p := a.raVerifier
	a.adminMutex.RUnlock()
	if p == nil {
		return empty, registry.ErrInvalid
	}
	metadata, err := preauthorizedCertificateData(p)
	if err != nil {
		return empty, err
	}
	out := RAResult{SPKI: v.Request.SPKI, Metadata: metadata}
	for _, c := range chain {
		out.Chain = append(out.Chain, c.Raw)
	}
	return out, nil
}

// RARevocation records only the authorized historical object. The journal
// authenticates the mTLS principal and the bound one-use JWS first.
type RARevocation struct {
	Binding            RABinding
	Actor, Proof, Leaf registry.Digest
	Reason             int
	At                 time.Time
}

func (a *Authority) authorizeRARevocation(v RARevocation) (*ScopedLists, registry.RevocationAuthorization, error) {
	var empty registry.RevocationAuthorization
	x, res, err := a.raObject(v.Binding)
	if err != nil {
		return nil, empty, err
	}
	r := res.Request
	result, err := x.store.Receipt(res.ID)
	if err != nil || result.Fingerprint != v.Leaf {
		return nil, empty, registry.ErrConflict
	}
	if _, err := x.store.Revocation(res.ID); err == nil {
		return nil, empty, ErrRevocationDenied
	} else if !errors.Is(err, registry.ErrMissing) {
		return nil, empty, err
	}
	profile, err := x.store.IssuedProfile(res.ID)
	if err != nil {
		return nil, empty, err
	}
	grant, ok := x.grants[revocationKey{r.Path.Generation, r.Provisioner, decision.Native, profile}]
	if !ok || !grant.Token {
		return nil, empty, ErrRevocationDenied
	}
	if _, ok = x.rules[r.Publication]; !ok {
		return nil, empty, registry.ErrConflict
	}
	rev, err := x.revision()
	if err != nil {
		return nil, empty, err
	}
	state, err := x.store.IssuerState(r.Path.Generation)
	if err != nil {
		return nil, empty, err
	}
	auth := registry.RevocationAuthorization{
		Request: registry.RevocationRequest{Authority: x.store.AuthorityID(), Epoch: x.store.Epoch(), Revision: rev.Number, Issuance: res.ID, Reason: v.Reason, At: v.At, Actor: v.Actor, Proof: v.Proof},
		Policy:  copyListPolicy(grant.Policy),
		Facts:   decision.Request{Scope: grant.Policy.Scope, Intent: decision.Revoke, Proof: decision.AuthorizedRevocation, Authorized: true, State: state, Now: time.Now().UTC()},
	}
	if !decision.Evaluate(auth.Facts, auth.Policy).Allowed() {
		return nil, empty, ErrRevocationDenied
	}
	return x, auth, nil
}

// RevokeRA reserves the authenticated intent in the independent journal
// after policy validation and before the durable decision. Reason one
// therefore uses exactly the same compromise guard as native revocation.
func (a *Authority) RevokeRA(ctx context.Context, v RARevocation, engage func() error) error {
	if ctx == nil || engage == nil || ctx.Err() != nil {
		return registry.ErrInvalid
	}
	x, auth, err := a.authorizeRARevocation(v)
	if err != nil {
		return err
	}
	if err = engage(); err != nil {
		return err
	}
	durable, cancel := a.preauthorizedResultContext(ctx)
	defer cancel()
	if err := racut.Check(durable, racut.Revoking); err != nil {
		return err
	}
	_, err = x.guard.Revoke(durable, x.store, auth)
	if err != nil {
		return err
	}
	return racut.Check(durable, racut.Revoked)
}

// ReadRARevocation requires the original operation proof, independent
// of the current default issuer and of CRL generation.
func (a *Authority) ReadRARevocation(v RARevocation) (registry.CRLDecision, error) {
	x, res, err := a.raObject(v.Binding)
	if err != nil {
		return registry.CRLDecision{}, err
	}
	d, err := x.store.Revocation(res.ID)
	if err != nil {
		return registry.CRLDecision{}, err
	}
	if d.Conservatory || d.Fingerprint != v.Leaf || d.Request.Proof != v.Proof || d.Request.Actor != v.Actor || d.Request.Reason != v.Reason || !d.Request.At.Equal(v.At) || d.Scope != res.Request.Publication || d.Serial != res.Request.Serial {
		return registry.CRLDecision{}, registry.ErrConflict
	}
	return d, nil
}

func (a *Authority) PublishRAList(ctx context.Context, v RARevocation) error {
	d, err := a.ReadRARevocation(v)
	if err != nil {
		return err
	}
	x := a.ScopedLists()
	if x == nil {
		return ErrRevisionRequired
	}
	return x.Publish(ctx, d.Scope)
}

// CurrentRAList returns verified, currently published bytes in the exact
// historical distribution scope. It never generates a new list.
func (a *Authority) CurrentRAList(v RARevocation, at time.Time) ([]byte, error) {
	d, err := a.ReadRARevocation(v)
	if err != nil {
		return nil, err
	}
	x := a.ScopedLists()
	if x == nil {
		return nil, ErrRevisionRequired
	}
	return x.store.PublishedCRL(d.Scope, at)
}

// SettleRAIssue requires the exact record verified by the independent RA
// journal. It never signs and cannot turn a dispatched request into a refusal.
func (a *Authority) SettleRAIssue(b RABinding, serial string) (registry.EffectState, error) {
	if a == nil || a.config == nil || a.config.RAOperations == nil || !b.Assignment.Valid() {
		return "", registry.ErrInvalid
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return "", ErrRevisionRequired
	}
	x := snap.lists
	return x.guard.SettleRAIssue(x.store, b.selection(a.config.RAOperations.Provisioner), b.Assignment, serial)
}

// RARevocationOutcome describes the journaled mandate, not the current
// revocation status of another mandate for the same certificate.
type RARevocationOutcome string

const (
	RARevocationApplied RARevocationOutcome = "APPLIED"
	RARevocationClosed  RARevocationOutcome = "NOT_APPLIED"
	RARevocationOther   RARevocationOutcome = "DECISION_CONFLICT"
)

// SettleRARevocation returns a terminal refusal only if an immutable other
// decision won or a transaction sealed this exact mandate against late writes.
func (a *Authority) SettleRARevocation(v RARevocation) (RARevocationOutcome, error) {
	x, res, err := a.raObject(v.Binding)
	if err != nil {
		return "", err
	}
	result, err := x.store.Receipt(res.ID)
	if err != nil || result.Fingerprint != v.Leaf {
		return "", registry.ErrStore
	}
	d, err := x.store.Revocation(res.ID)
	if errors.Is(err, registry.ErrMissing) {
		err = x.guard.SealRARevocation(x.store, res, v.Leaf, v.Proof)
		if err == nil {
			return RARevocationClosed, nil
		}
		if !errors.Is(err, registry.ErrConflict) {
			return "", err
		}
		d, err = x.store.Revocation(res.ID)
	}
	if err != nil {
		return "", err
	}
	if d.Serial != res.Request.Serial || d.Scope != res.Request.Publication || d.Generation != res.Request.Path.Generation ||
		!d.Conservatory && d.Fingerprint != v.Leaf {
		return "", registry.ErrStore
	}
	if d.Conservatory || d.Request.Proof != v.Proof {
		return RARevocationOther, nil
	}
	if _, err = a.ReadRARevocation(v); err != nil {
		return "", err
	}
	return RARevocationApplied, nil
}
