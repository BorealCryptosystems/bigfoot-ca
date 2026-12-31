// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// IssuerBootstrapFile is an operator-controlled revision preparation request.
// Service.Revision is the independently retained base. The initial-activation
// functions require it to have no active candidate. Approval identifies the
// operator's approval record; it is not an
// authentication credential. Policies explicitly grant each allowed operation.
// Preparation, first CRL publication and activation are separate local actions.
// Subsequent changes use PrepareNextIssuerRevision and the authenticated
// administrative routes; the initial-activation adapter cannot activate them.
type IssuerBootstrapFile struct {
	Replicas *registry.ReplicaRequirement `json:"replicas,omitempty"`
	Service  IssuerServiceFile            `json:"service"`
	Approval registry.Digest              `json:"approval"`
	Policies authority.IssuerPolicies     `json:"policies"`
}

// PrepareInitialIssuerRevision checks the existing archived paths, keys and
// policy document and saves an inactive proposal. It does not register scopes,
// approve trust, publish CRLs or activate a revision. The returned digest is
// required explicitly by the subsequent publication and activation calls.
// Stop all writers and protect the manifest and its ancestor directories.
func PrepareInitialIssuerRevision(ctx context.Context, cfg *config.Config, filename string) (ref registry.Digest, err error) {
	b, err := openIssuerBootstrap(ctx, cfg, filename, registry.Digest{})
	if err != nil {
		return ref, err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	return b.candidate.Activation.Candidate, nil
}

// PublishInitialIssuerCRL publishes one named scope of an exact prepared
// candidate. The local listener binding and existing publication policy are
// checked by IssuerRuntime. This never starts a listener or makes a network
// request. A scope with a prior reservation is refused, including an uncertain
// or completed publication; inspect its durable result instead of replaying.
func PublishInitialIssuerCRL(ctx context.Context, cfg *config.Config, filename string, candidate, scope registry.Digest) (err error) {
	if candidate == (registry.Digest{}) || scope == (registry.Digest{}) {
		return registry.ErrInvalid
	}
	b, err := openIssuerBootstrap(ctx, cfg, filename, candidate)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	status, err := b.owned.store.CRLStatus(scope)
	if err != nil {
		return err
	}
	if status.Reserved != "" {
		return registry.ErrConflict
	}
	b.permit.Action = authority.PublishCandidate
	return b.owned.service.Runtime().Prepublish(ctx, b.permit, b.candidate, scope)
}

// ActivateInitialIssuerRevision commits the first revision only after every
// existing activation check succeeds. It does not publish missing lists or
// retry a signature. The returned service document pins the committed revision
// for LoadIssuerService; retain it independently before starting the server.
// A non-nil result with an error means activation committed but cleanup failed.
// An error without a result can also follow an uncertain durable write: inspect
// the registry rather than repeating activation blindly.
func ActivateInitialIssuerRevision(ctx context.Context, cfg *config.Config, filename string, candidate registry.Digest) (result *IssuerServiceFile, err error) {
	if candidate == (registry.Digest{}) {
		return nil, registry.ErrInvalid
	}
	b, err := openIssuerBootstrap(ctx, cfg, filename, candidate)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	if b.document.Service.RegistryDatabase != nil {
		b.permit.Action = authority.InspectRevision
		if err := b.owned.service.Runtime().Validate(ctx, b.permit, b.candidate); err != nil {
			return nil, err
		}
	}
	b.permit.Action = authority.ChangeRevision
	status, err := b.owned.service.Runtime().Activate(ctx, b.permit, b.candidate)
	if status.Revision.Candidate != (registry.Digest{}) {
		// Runtime owns the catalog from the successful durable switch onward.
		b.catalog = nil
		b.document.Service.Revision = status.Revision
		result = &b.document.Service
	}
	return result, err
}

type issuerBootstrap struct {
	borrowed  bool
	document  IssuerBootstrapFile
	owned     *LocalIssuerService
	catalog   *issuers.Catalog
	candidate authority.IssuerCandidate
	permit    authority.RevisionPermit
}

func (b *issuerBootstrap) close() error {
	if b.catalog != nil {
		if err := b.catalog.Close(); err != nil {
			return errors.Join(issuers.ErrClose, err)
		}
	}
	if b.borrowed {
		return nil
	}
	return b.owned.Close()
}

func openIssuerBootstrap(ctx context.Context, cfg *config.Config, filename string, expected registry.Digest) (_ *issuerBootstrap, err error) {
	if ctx == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan, err := cfg.ConfiguredIssuerPlan()
	if err != nil {
		return nil, err
	}
	raw, err := readIssuerFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	b := &issuerBootstrap{owned: &LocalIssuerService{}}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || d.Decode(&b.document) != nil {
		return nil, ErrIssuerServiceFile
	}
	doc := b.document.Service
	if (doc.RegistryDatabase == nil) != (b.document.Replicas == nil) ||
		!issuerFilePath(doc.RegistryDirectory) || doc.Revision.Number == 0 ||
		doc.PendingRevision != nil ||
		doc.Revision.Candidate != (registry.Digest{}) || b.document.Approval == (registry.Digest{}) ||
		doc.AdmissionWaitSeconds == 0 || doc.AdmissionCapacity == 0 || doc.AdmissionCapacity > registry.MaxPlanBindings ||
		len(doc.Sources) > registry.MaxPlanIssuers || len(doc.TokenManagers) > registry.MaxPlanIssuers ||
		doc.OtherRoles == nil || len(doc.OtherRoles) > registry.MaxPlanBindings {
		return nil, ErrIssuerServiceFile
	}
	at := time.Now().UTC()
	policy, err := b.document.Policies.Digest(at)
	if err != nil {
		return nil, err
	}
	roles := make([]identity.PublicKey, 0, len(doc.OtherRoles))
	for _, raw := range doc.OtherRoles {
		key, err := identity.ParseSPKI(raw)
		if err != nil {
			return nil, ErrIssuerServiceFile
		}
		roles = append(roles, key)
	}
	b.owned.store, err = openIssuerRegistry(doc.RegistryDirectory, doc.RegistryConfiguration, doc.RegistryDatabase)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, b.close())
		}
	}()
	store := b.owned.store
	head, err := store.CurrentRevision()
	if err != nil || head != doc.Revision || store.AuthorityID().String() != cfg.AuthorityConfig.AuthorityID {
		return nil, errors.Join(registry.ErrConflict, err)
	}
	proposal := registry.Proposal{
		Authority: store.AuthorityID(), Epoch: store.Epoch(), Expected: head.Number,
		Policy: policy, Approval: b.document.Approval,
		Participants: []uuid.UUID{doc.RegistryConfiguration.Site.Domain}, Replicas: b.document.Replicas,
	}
	if expected != (registry.Digest{}) {
		stored, err := store.LoadProposal(expected)
		if err != nil {
			return nil, err
		}
		proposal.Spec = plan.Spec()
		want, err := json.Marshal(proposal)
		if err != nil {
			return nil, registry.ErrInvalid
		}
		got, err := json.Marshal(stored)
		if err != nil || !bytes.Equal(want, got) {
			return nil, registry.ErrConflict
		}
		proposal.Spec = registry.RevisionSpec{}
	}
	guard, err := openIssuerGuard(store, doc)
	if err != nil {
		return nil, err
	}
	b.owned.service, err = NewIssuerService(cfg, store, guard, time.Duration(b.document.Policies.LifetimeSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	sources, clearSecrets, err := b.owned.openSources(ctx, store, doc, plan.Spec())
	defer clearSecrets()
	if err != nil {
		return nil, err
	}
	if expected == (registry.Digest{}) {
		b.catalog, expected, err = plan.PrepareRevision(store, proposal, sources, roles, at)
	} else {
		b.catalog, err = plan.Prepare(store, sources, roles, at)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.permit = authority.RevisionPermit{Expected: head, Candidate: expected, Approval: proposal.Approval, Epoch: proposal.Epoch}
	b.candidate = authority.IssuerCandidate{
		Keys: b.catalog, Policies: b.document.Policies,
		Activation: registry.Activation{Authority: proposal.Authority, Epoch: proposal.Epoch,
			Expected: head, Candidate: expected, Approval: proposal.Approval, Policy: policy, OtherRoles: roles},
	}
	return b, nil
}
