// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

type bindingAction string

const (
	addIssuer     bindingAction = "add"
	defaultIssuer bindingAction = "default"
	moveIssuer    bindingAction = "move"
)

// A change targets a resolved adapter ID and exactly one population.
// Omitting a population never chooses between two matching bindings.
type bindingChange struct {
	Action      bindingAction
	Provisioner string
	Population  string
	From, To    uuid.UUID
}

func (c bindingChange) resolve(spec registry.RevisionSpec, adapter provisioner.Type) (int, error) {
	switch adapter {
	case provisioner.TypeJWK, provisioner.TypeACME, provisioner.TypeX5C, provisioner.TypeK8sSA, provisioner.TypeOIDC, provisioner.TypeSCEP:
	default:
		return -1, registry.ErrInvalid
	}
	index := -1
	for i, b := range spec.Bindings {
		if b.Provisioner != c.Provisioner || c.Population != "" && b.EffectivePopulation() != c.Population {
			continue
		}
		if index >= 0 {
			return -1, registry.ErrConflict
		}
		index = i
	}
	if index < 0 {
		return -1, registry.ErrMissing
	}
	b := spec.Bindings[index]
	if b.Protocol == registry.RA || (b.Protocol == registry.ACME) != (adapter == provisioner.TypeACME) || adapter != provisioner.TypeJWK && b.Fixed == uuid.Nil {
		return -1, registry.ErrInvalid
	}
	return index, nil
}

func (c bindingChange) apply(b registry.IssuerBinding, adapter provisioner.Type) (registry.IssuerBinding, error) {
	if c.To == uuid.Nil || c.To == c.From || (c.Action == moveIssuer) != (c.From != uuid.Nil) {
		return registry.IssuerBinding{}, registry.ErrInvalid
	}
	if b.Fixed != uuid.Nil {
		if c.Action == moveIssuer {
			if b.Fixed != c.From {
				return registry.IssuerBinding{}, registry.ErrConflict
			}
			b.Fixed = c.To
			return b, nil
		}
		if adapter != provisioner.TypeJWK || c.Action != addIssuer {
			return registry.IssuerBinding{}, registry.ErrInvalid
		}
		b.Default = b.Fixed
		b.Allowed = []uuid.UUID{b.Fixed}
		b.Fixed = uuid.Nil
	}
	b.Allowed = slices.Clone(b.Allowed)
	dst := slices.Index(b.Allowed, c.To)
	switch c.Action {
	case addIssuer:
		if dst >= 0 {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		b.Allowed = append(b.Allowed, c.To)
	case defaultIssuer:
		if dst < 0 || b.Default == c.To {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		b.Default = c.To
	case moveIssuer:
		src := slices.Index(b.Allowed, c.From)
		if src < 0 {
			return registry.IssuerBinding{}, registry.ErrConflict
		}
		if dst >= 0 {
			b.Allowed = slices.Delete(b.Allowed, src, src+1)
		} else {
			b.Allowed[src] = c.To
		}
		if b.Default == c.From {
			b.Default = c.To
		}
	default:
		return registry.IssuerBinding{}, registry.ErrInvalid
	}
	return b, nil
}

// The caller supplies the adapter from the current authenticated service,
// never from a request. Retain other populations, membership and list order.
func (c bindingChange) selection(spec registry.RevisionSpec, adapter provisioner.Type) (registry.RevisionSpec, error) {
	if registry.ValidateRevisionSpec(spec) != nil {
		return registry.RevisionSpec{}, registry.ErrInvalid
	}
	index, err := c.resolve(spec, adapter)
	if err != nil {
		return registry.RevisionSpec{}, err
	}
	next, err := c.apply(spec.Bindings[index], adapter)
	if err != nil {
		return registry.RevisionSpec{}, err
	}
	spec.Bindings = slices.Clone(spec.Bindings)
	spec.Bindings[index] = next
	if registry.ValidateRevisionSpec(spec) != nil {
		return registry.RevisionSpec{}, registry.ErrConflict
	}
	return spec, nil
}

// CheckIssuance verifies the selected destination, not just the shape of
// existing rows. Build checks the revision in isolation. The service also
// supplies the authenticated provisioner before reservation and approval.
// A positive preflight never replaces authorization of the real request.
func (x IssuerPlanChange) CheckIssuance(spec registry.RevisionSpec, rules IssuerPolicies, prov provisioner.Interface, at time.Time) error {
	binding := bindingChange{Provisioner: x.Provisioner, Population: x.Population}
	index, err := binding.resolve(spec, x.Adapter)
	if err != nil {
		return err
	}
	b := spec.Bindings[index]
	// Before enrollment there is no new generation ID. Inspect the rows
	// that Build would inherit, with the declared new signer. This check
	// cannot reserve a key or authorize a signature.
	project := x.New != nil && x.To == uuid.Nil
	target := x.To
	if project {
		if err := x.CheckNewIssuer(spec); err != nil {
			return err
		}
		target = x.From
		if target == uuid.Nil {
			target = b.Default
		}
	}
	if target == uuid.Nil || (b.Fixed != target && !slices.Contains(b.Allowed, target)) {
		return registry.ErrConflict
	}
	if prov != nil && (prov.GetID() != b.Provisioner || prov.GetType() != x.Adapter) {
		return registry.ErrConflict
	}
	protocol := decision.Native
	if b.Protocol == registry.ACME {
		protocol = decision.ACME
	}
	for _, issuer := range spec.Issuers {
		if issuer.Path.Generation != target {
			continue
		}
		for _, row := range rules.Certificates {
			s := row.Scope
			if s.Generation != target || s.Protocol != protocol || s.Provisioner != b.Provisioner || s.Population != b.EffectivePopulation() || s.Signer != issuer.Profile {
				continue
			}
			state := issuer.State
			if project {
				if row.Exception != nil || len(row.Exceptions) > 0 || row.CertificateSigning == decision.ByException || row.CRLSigning == decision.ByException {
					return registry.ErrConflict
				}
				state = decision.Active
				s.Signer = x.New.Profile
				row.Scope = s
			}
			r := decision.Request{Scope: s, Authorized: true, State: state, SigningReady: true, LeafReady: true, SignerKey: decision.Clear, Key: decision.Clear, Now: at, Proof: decision.SignedRequest, Intent: decision.Issue}
			subject := s.Subject.Algorithm
			if protocol == decision.ACME {
				r.Intent, r.Proof, r.Account = "", decision.OrderAndCSR, "preview"
				if !subject.ValidSigner() {
					r.Proof = decision.OrderAndKEM
				}
			}
			if !decision.Evaluate(r, row).Allowed() {
				continue
			}
			if prov != nil {
				policy := provisioner.SubjectPolicy(prov)
				if !policy.AllowsOperation(provisioner.IssueX509) {
					continue
				}
				if subject.ValidSigner() && (!provisioner.AllowsSignatureSubjectSelection(prov, s.Signer.Name, subject.Name) || policy.CheckKeyParameters(subject.Name, subject.Bits, subject.Curve) != nil) {
					continue
				}
			}
			return nil
		}
	}
	return registry.ErrConflict
}

// A new issuer cannot inherit an exception or turn a conditional signature
// into an unconditional grant. An exceptional row needs a separate decision.
// Revocation grants on the old issuer are never consumed by this projection.
func successorPolicy(original decision.Policy, target registry.IssuerSpec) (decision.Policy, error) {
	if target.Path.Generation == uuid.Nil || original.Scope.Generation == target.Path.Generation ||
		target.State != decision.Active || !target.Profile.ValidSigner() {
		return decision.Policy{}, registry.ErrInvalid
	}
	if original.Exception != nil || len(original.Exceptions) > 0 || original.CertificateSigning == decision.ByException || original.CRLSigning == decision.ByException {
		return decision.Policy{}, registry.ErrConflict
	}
	row := original.Clone()
	row.Scope.Generation = target.Path.Generation
	row.Scope.Signer = target.Profile
	return row, nil
}
