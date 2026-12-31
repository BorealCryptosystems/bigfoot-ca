// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/x509"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// ValidateActivation exercises every non-retired signer without changing
// the active revision. Pass the complete other-role inventory checked at
// construction and leave Signers nil. Successful validation is not a lease.
func (c *Catalog) ValidateActivation(ctx context.Context, guard *registry.Guard, store *registry.Store, a registry.Activation) error {
	return c.withSigners(ctx, guard, store, a, func(bound registry.Activation) error {
		return guard.ValidateActivation(ctx, store, bound)
	})
}

// Activate checks possession again and keeps ownership of all handles
// stable through the registry's conditional switch. Inputs follow
// ValidateActivation. Reconcile an uncertain result against CurrentRevision.
func (c *Catalog) Activate(ctx context.Context, guard *registry.Guard, store *registry.Store, a registry.Activation) (registry.Revision, error) {
	var rev registry.Revision
	err := c.withSigners(ctx, guard, store, a, func(bound registry.Activation) error {
		next, err := guard.Activate(ctx, store, bound)
		if err == nil {
			rev = next
		}
		return err
	})
	return rev, err
}

// CheckCurrent proves the handles against the already active revision on
// startup. Both Candidate and Expected.Candidate must name that revision.
// An unprepared, missing or different signer is never replaced implicitly.
func (c *Catalog) CheckCurrent(ctx context.Context, guard *registry.Guard, store *registry.Store, a registry.Activation) error {
	return c.withSigners(ctx, guard, store, a, func(bound registry.Activation) error {
		return guard.CheckCurrent(ctx, store, bound)
	})
}

// CheckPublisher checks the exact active signers and role inventory for
// local publication repair. It cannot admit ordinary service. Run
// CheckCurrent after repairing and confirming every required list.
func (c *Catalog) CheckPublisher(ctx context.Context, guard *registry.Guard, store *registry.Store, a registry.Activation) error {
	return c.withSigners(ctx, guard, store, a, func(bound registry.Activation) error {
		return guard.CheckPublisher(ctx, store, bound)
	})
}

func (c *Catalog) withSigners(ctx context.Context, guard *registry.Guard, store *registry.Store,
	a registry.Activation, apply func(registry.Activation) error,
) error {
	if ctx == nil || guard == nil || store == nil || a.Signers != nil {
		return registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || c.membership == nil || !c.membership.TryRLock() {
		return ErrClosed
	}
	defer c.membership.RUnlock()
	if c.membership.closed {
		return ErrClosed
	}
	if c.membership.store != store || !c.membership.sameRoles(a.OtherRoles) {
		return ErrConflict
	}
	p, err := store.LoadProposal(a.Candidate)
	if err != nil {
		return err
	}
	// The exact SPKI inventory is retained privately, including original
	// algorithm restrictions. No provider or caller can supply a callback.
	a.OtherRoles = slices.Clone(c.membership.roles)
	a.Signers = make([]registry.SignerBinding, 0, len(p.Spec.Issuers))
	for _, spec := range p.Spec.Issuers {
		if spec.State == decision.Retired {
			continue
		}
		e := c.entries[spec.Path.Generation]
		if e == nil || e.signer == nil {
			return ErrClosed
		}
		b := e.signer
		if b.store != store || b.path != spec.Path || b.keyRef != spec.KeyRef || b.profile != spec.Profile {
			return ErrConflict
		}
		a.Signers = append(a.Signers, registry.SignerBinding{
			Path:          b.path,
			KeyRef:        b.keyRef,
			Provider:      b.provider,
			PortableToken: b.portableToken,
			Prove:         e.proveReadiness,
		})
	}
	if len(a.Signers) != len(c.entries) {
		return ErrConflict
	}
	return apply(a)
}

func (m *membership) sameRoles(roles []identity.PublicKey) bool {
	if roles == nil || len(roles) != len(m.roles) || len(roles) > registry.MaxPlanBindings {
		return false
	}
	keys := make(map[string]struct{}, len(m.roles))
	for _, k := range m.roles {
		keys[string(k.RawDER())] = struct{}{}
	}
	for _, k := range roles {
		raw := string(k.RawDER())
		if _, ok := keys[raw]; !ok {
			return false
		}
		delete(keys, raw)
	}
	return len(keys) == 0
}

// Called only after the registry has claimed the physical provider. The
// subject is a fixed-format commitment, never a caller-supplied CSR template.
// The registry independently authenticates the CSR and its exact signed key.
func (e *entry) proveReadiness(ctx context.Context, challenge registry.Digest) ([]byte, error) {
	subject, err := registry.ReadinessSubject(challenge)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.signer == nil {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	der, err := e.signer.key.csr(&x509.CertificateRequest{RawSubject: subject})
	if err != nil || len(der) == 0 || len(der) > limits().MaxBytes {
		return nil, ErrProof
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return der, nil
}
