// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func checkPlanTarget(access authority.IssuerPlanAccess, x planIntent, q registry.Proposal, rules authority.IssuerPolicies) error {
	prov, err := access.Resolve(x.Input.Provisioner)
	if err != nil || prov == nil {
		return authority.ErrIssuerPermission
	}
	change := authority.IssuerPlanChange{To: x.To, Adapter: x.Adapter, Population: x.Input.Population, Provisioner: x.Provisioner}
	return change.CheckIssuance(q.Spec, rules, prov, time.Now().UTC())
}

func (p *planService) apply(ctx context.Context, access authority.IssuerPlanAccess, x planIntent, plan registry.GuidedPlan, transfer []byte) (out registry.GuidedPlan, err error) {
	s := p.owner.store
	var scope registry.Digest
	if x.Input.KeyAlias != "" {
		if !access.Grant.PublishPlan {
			return out, authority.ErrIssuerPermission
		}
		if _, err = p.checkLocal(x); err != nil {
			return out, err
		}
		for _, v := range plan.Proposal.Spec.Issuers {
			if v.Path.Generation == plan.Reference.ID {
				status, _, e := s.ParentStatus(v.Path)
				if e != nil || status.Revoked || !status.Fresh(time.Now().UTC()) || !x.Input.SameDN && status.Fingerprint != plan.Evidence || v.KeyRef != x.Key {
					return out, registry.ErrConflict
				}
				scope = v.CRLScope
			}
		}
		if scope == (registry.Digest{}) {
			return out, registry.ErrConflict
		}
	}
	raw, err := s.PlanPolicy(plan)
	if err != nil {
		return out, err
	}
	var policies authority.IssuerPolicies
	if json.Unmarshal(raw, &policies) != nil {
		return out, registry.ErrStore
	}
	hash, err := policies.Digest(time.Now().UTC())
	if err != nil || hash != plan.Proposal.Policy {
		return out, registry.ErrConflict
	}
	if x.Input.KeyAlias != "" {
		x.To = plan.Reference.ID
	}
	if x.Input.To != "" || x.Input.KeyAlias != "" {
		if err = checkPlanTarget(access, x, plan.Proposal, policies); err != nil {
			return out, err
		}
	}
	if !access.Grant.AllowException {
		for _, row := range policies.Certificates {
			if row.Exception != nil || len(row.Exceptions) > 0 {
				return out, authority.ErrIssuerPermission
			}
		}
		for _, row := range policies.Publication {
			if row.Policy.Exception != nil || len(row.Policy.Exceptions) > 0 {
				return out, authority.ErrIssuerPermission
			}
		}
	}
	var t registry.ContinuityTransfer
	if x.Input.SameDN {
		if err = s.CheckPlanContinuity(plan, access.Actor, time.Now().UTC()); err != nil {
			return out, err
		}
		if transfer != nil {
			if plan.Candidate == (registry.Digest{}) || decodeGuidedEvidence(transfer, &t) != nil || t.Target.Generation != plan.Reference.ID || t.Candidate != plan.Candidate || t.Actor != (registry.Digest{}) && t.Actor != access.Actor {
				return out, registry.ErrConflict
			}
			t.Actor = access.Actor
			_, auth, e := s.ContinuityPublication(plan.Candidate, t.Target)
			if e != nil || auth == (registry.Digest{}) || auth != t.Authorization {
				return out, registry.ErrConflict
			}
		}
	}
	racut.Mark("plan-approving")
	approved, err := s.ApprovePlan(ctx, plan.Reference, plan.Fingerprint, access.Actor)
	if err != nil {
		return out, err
	}
	if approved.Receipt.Number != 0 {
		return approved, nil
	}
	q := approved.Proposal
	if err = s.CheckRevisionBase(q); err != nil {
		return out, err
	}
	racut.Mark("candidate-loading")
	c, err := p.candidate(ctx, approved, policies)
	if err != nil {
		return out, err
	}
	if transfer != nil {
		c.Activation.Continuity = []registry.ContinuityTransfer{t}
	}
	taken := false
	defer func() {
		if !taken {
			err = errors.Join(err, c.Keys.Close())
		}
	}()
	racut.Mark("candidate-loaded")
	ref, err := s.PrepareRevision(q, time.Now().UTC())
	if err != nil || ref != approved.Candidate {
		return out, errors.Join(err, registry.ErrConflict)
	}
	racut.Mark("candidate-prepared")
	selected, err := encodeIssuerSelection(q.Spec)
	if err != nil {
		return out, err
	}
	if _, err = selected.checked(p.owner.witness.config, q.Spec); err != nil {
		return out, err
	}
	c.PreparePin = func() error { return p.owner.witness.stage(approved, selected) }
	c.CommitPin = func(ctx context.Context, head registry.Revision) error {
		return p.owner.witness.advance(ctx, s, head, selected)
	}
	taken, _, err = p.owner.administration.ApplyIssuerPlan(ctx, c, scope)
	if taken && errors.Is(err, registry.ErrWaitingReplicas) {
		return approved, registry.ErrWaitingReplicas
	}
	if err != nil {
		return out, err
	}
	if x.Input.SameDN && transfer == nil {
		return approved, nil
	}
	out, err = s.LookupPlan(plan.Request.Alias)
	if err == nil && (out.Receipt.Number != plan.Request.Base.Number+1 || out.Receipt.Candidate != ref) {
		return registry.GuidedPlan{}, registry.ErrUncertain
	}
	return out, err
}

func (p *planService) candidate(ctx context.Context, approved registry.GuidedPlan, policies authority.IssuerPolicies) (c authority.IssuerCandidate, err error) {
	q := approved.Proposal
	doc, anchors, err := p.localSelection(q.Spec)
	if err != nil {
		return c, err
	}
	roles := make([]identity.PublicKey, 0, len(doc.OtherRoles))
	for _, der := range doc.OtherRoles {
		key, e := identity.ParseSPKI(der)
		if e != nil {
			return c, registry.ErrInvalid
		}
		roles = append(roles, key)
	}
	selection, err := p.plan.WithSelection(q.Spec, anchors)
	if err != nil {
		return c, err
	}
	resources := &LocalIssuerService{pool: p.owner.providerPool()}
	transferred := false
	defer func() {
		if !transferred && !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, resources.Close())
		}
	}()
	sources, clearSecrets, err := resources.openSources(ctx, p.owner.store, doc, q.Spec)
	defer clearSecrets()
	if err != nil {
		return c, err
	}
	keys, err := selection.Prepare(p.owner.store, sources, roles, time.Now().UTC())
	if err != nil {
		return c, err
	}
	if err = keys.OwnResources(resources); err != nil {
		return c, errors.Join(err, keys.Close())
	}
	transferred = true
	c = authority.IssuerCandidate{Keys: keys, Policies: policies, Activation: registry.Activation{
		Authority: q.Authority, Epoch: q.Epoch, Expected: approved.Request.Base, Candidate: approved.Candidate,
		Approval: q.Approval, Policy: q.Policy, OtherRoles: roles}}
	return c, nil
}

func (p *planService) localSelection(spec registry.RevisionSpec) (IssuerServiceFile, []string, error) {
	doc := p.owner.document

	entries := make(map[string]IssuerSourceFile)
	for _, e := range doc.Sources {
		entries[e.KeyRef] = e
	}
	for _, key := range p.keys {
		entries[key.entry.KeyRef] = key.entry
	}
	var anchors []string
	for _, root := range p.roots {
		_, hash, e := localAnchorDigest(root.file)
		if e != nil || hash != root.digest {
			return doc, nil, registry.ErrConflict
		}
		anchors = append(anchors, root.file)
	}
	slices.Sort(anchors)
	doc.Sources = nil
	needed := map[string]bool{}
	for _, issuer := range spec.Issuers {
		if issuer.State == decision.Retired {
			continue
		}
		entry, ok := entries[publicHex(issuer.KeyRef)]
		if !ok {
			return doc, nil, registry.ErrMissing
		}
		doc.Sources = append(doc.Sources, entry)
		if entry.Token != nil {
			needed[entry.Token.Manager] = true
		}
	}
	doc.TokenManagers = slices.DeleteFunc(slices.Clone(doc.TokenManagers), func(m IssuerTokenManager) bool { return !needed[m.Name] })
	return doc, anchors, nil
}
