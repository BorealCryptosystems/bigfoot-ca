// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// IssuerStartup selects an already committed revision for local startup.
// Revision must come from the operator's retained configuration, not from
// adopting whatever head happens to be in the store. Plan must describe that
// exact revision. OtherRoles is the complete trusted public-key inventory for
// the other service roles; nil is not an empty inventory.
// Sources are transient local credentials, never an HTTP request or a receipt.
type IssuerStartup struct {
	Revision   registry.Revision
	Plan       *config.IssuerPlan
	Sources    map[registry.Digest]issuers.Source
	OtherRoles []identity.PublicKey
}

// ReopenIssuerService verifies and opens the pinned, committed selection.
// It loads the exact stored policies without adding grants or changing the
// revision. It does not initialize a store, import trust, issue a certificate,
// publish a CRL or repair incomplete operations. Stale or incomplete state
// fails closed. Key opening includes the existing proof of possession.
//
// The caller owns the already verified store, guard and source providers. On
// failure all newly opened catalog handles are closed; cleanup errors are
// preserved. On success close Runtime after stopping the attached CA. Neither
// the store nor the caller's provider managers are closed by this function.
func ReopenIssuerService(ctx context.Context, cfg *config.Config, store *registry.Store, guard *registry.Guard, input IssuerStartup) (*IssuerService, error) {
	return openIssuerService(ctx, cfg, store, guard, input, authority.ReopenRevision, nil)
}

// Both local operations verify the same pinned selection and policies. Only
// reopening transfers the prepared catalog to the live runtime; maintenance
// closes it without enabling traffic or changing the active revision.
func openIssuerService(ctx context.Context, cfg *config.Config, store *registry.Store, guard *registry.Guard, input IssuerStartup, action authority.RevisionAction, resources io.Closer) (*IssuerService, error) {
	if ctx == nil || cfg == nil || store == nil || guard == nil || input.Plan == nil ||
		action != authority.ReopenRevision && action != authority.RepairPublication ||
		input.OtherRoles == nil || len(input.OtherRoles) > registry.MaxPlanBindings ||
		len(input.Sources) > registry.MaxPlanIssuers || input.Revision.Number == 0 ||
		input.Revision.Candidate == (registry.Digest{}) {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	head, err := store.CurrentRevision()
	if err != nil {
		return nil, err
	}
	if head != input.Revision {
		return nil, registry.ErrConflict
	}
	proposal, err := store.LoadProposal(head.Candidate)
	if err != nil {
		return nil, err
	}
	// The proposal's order and every public field participate in its digest.
	// Compare before opening providers, including bindings and parent policy.
	selected, err := json.Marshal(input.Plan.Spec())
	if err != nil {
		return nil, registry.ErrInvalid
	}
	committed, err := json.Marshal(proposal.Spec)
	if err != nil || !bytes.Equal(selected, committed) {
		return nil, registry.ErrConflict
	}
	policies, err := storedIssuerPolicies(store, head.Candidate, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	service, err := NewIssuerService(cfg, store, guard, time.Duration(policies.LifetimeSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	catalog, err := input.Plan.Prepare(store, input.Sources, input.OtherRoles, time.Now().UTC())
	if err != nil {
		return nil, errors.Join(err, service.Runtime().Close())
	}
	if resources != nil {
		if err := catalog.OwnResources(resources); err != nil {
			return nil, errors.Join(err, catalog.Close(), service.Runtime().Close())
		}
	}
	permit := authority.RevisionPermit{
		Action: action, Expected: head, Candidate: head.Candidate,
		Approval: proposal.Approval, Epoch: store.Epoch(),
	}
	candidate := authority.IssuerCandidate{
		Keys: catalog, Policies: policies,
		Activation: registry.Activation{
			Authority: store.AuthorityID(), Epoch: permit.Epoch,
			Expected: head, Candidate: head.Candidate,
			Approval: proposal.Approval, Policy: proposal.Policy, OtherRoles: input.OtherRoles,
		},
	}
	if action == authority.RepairPublication {
		err = errors.Join(service.Runtime().Repair(ctx, permit, candidate), catalog.Close())
		if err != nil {
			return nil, errors.Join(err, service.Runtime().Close())
		}
		return service, nil
	}
	if _, err = service.Runtime().Reopen(ctx, permit, candidate); err != nil {
		return nil, errors.Join(err, catalog.Close(), service.Runtime().Close())
	}
	return service, nil
}

func storedIssuerPolicies(store *registry.Store, candidate registry.Digest, at time.Time) (authority.IssuerPolicies, error) {
	var policies authority.IssuerPolicies
	raw, err := store.LoadPolicyDocument(candidate)
	if err != nil {
		return policies, err
	}
	if json.Unmarshal(raw, &policies) != nil {
		return authority.IssuerPolicies{}, registry.ErrStore
	}
	// Runtime stores the canonical typed encoding. Re-encoding rejects unknown
	// or duplicate fields, case aliases and numbers that changed on decoding.
	canonical, err := json.Marshal(policies)
	if err != nil || !bytes.Equal(raw, canonical) {
		return authority.IssuerPolicies{}, registry.ErrStore
	}
	// Validate dimensions, grants and the whole-second duration before the
	// uint64-to-time.Duration conversion and before any signer is opened.
	if _, err = policies.Digest(at); err != nil {
		return authority.IssuerPolicies{}, err
	}
	return policies, nil
}
