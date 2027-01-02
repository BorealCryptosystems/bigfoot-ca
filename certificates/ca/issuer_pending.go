// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// IssuerPendingRevisionFile pins one already prepared revision for the
// authenticated administrative routes. Both paths are operator-controlled,
// absolute regular files. Configuration contains the proposed issuer selection;
// Manifest is an IssuerBootstrapFile with the exact current base, approval,
// policies and source inventory. Loading does not prepare, publish or activate.
// Candidate is the nonzero SHA-256 returned by preparation, in lowercase hex.
type IssuerPendingRevisionFile struct {
	Configuration string `json:"configuration"`
	Manifest      string `json:"manifest"`
	Candidate     string `json:"candidate"`
}

func (p IssuerPendingRevisionFile) valid() bool {
	ref, err := issuerDigest(p.Candidate)
	return err == nil && ref != (registry.Digest{}) && issuerFilePath(p.Configuration) && issuerFilePath(p.Manifest)
}

func (s *LocalIssuerService) stagePendingRevision(ctx context.Context, cfg *config.Config, management *authority.IssuerAdministration, pending IssuerPendingRevisionFile) error {
	ref, err := issuerDigest(pending.Candidate)
	if err != nil || ref == (registry.Digest{}) {
		return ErrIssuerServiceFile
	}
	raw, err := readIssuerFile(pending.Configuration, config.MaxConfigurationFileSize)
	if err != nil {
		return err
	}
	defer clear(raw)
	next, err := config.ParseConfigurationBytes(raw, pending.Configuration)
	if err != nil {
		return ErrIssuerServiceFile
	}
	b, err := s.loadRevisionCandidate(ctx, cfg, next, pending.Manifest, ref)
	if err != nil {
		return err
	}
	if err = management.Stage(b.candidate); err != nil {
		if closeErr := b.catalog.Close(); closeErr != nil {
			return errors.Join(err, issuers.ErrClose, closeErr)
		}
		return err
	}
	// Stage owns the independent catalog and its provider leases. A shared
	// manager remains open until every catalog using it has drained.
	b.catalog = nil
	return nil
}

// A revision changes the issuer selection and its explicit trust anchors,
// not listener identity, provisioner authentication or other service settings.
// Retain only a digest of the canonical settings, not another long-lived copy
// of configuration credentials. The caller's configuration is not mutated.
func issuerServiceSettings(cfg *config.Config) (registry.Digest, error) {
	if cfg == nil {
		return registry.Digest{}, ErrIssuerServiceFile
	}
	copy := *cfg
	copy.Root, copy.Issuers, copy.IssuerBindings = nil, nil, nil
	copy.MaxPopulationPrincipals = 0
	raw, err := json.Marshal(copy)
	defer clear(raw)
	if err != nil {
		return registry.Digest{}, err
	}
	return sha256.Sum256(raw), nil
}

func sameIssuerServiceSettings(current, next *config.Config) bool {
	a, err := issuerServiceSettings(current)
	if err != nil {
		return false
	}
	b, err := issuerServiceSettings(next)
	return err == nil && a == b
}

// loadRevisionCandidate uses the already reopened current runtime. A zero
// expected digest is reserved for explicit local preparation; startup always
// passes a nonzero digest and only reads the existing proposal. The caller
// owns provider cleanup; a successful result owns its independent catalog.
func (s *LocalIssuerService) loadRevisionCandidate(ctx context.Context, current, next *config.Config, filename string, expected registry.Digest) (_ *issuerBootstrap, err error) {
	if ctx == nil || s == nil || s.service == nil || s.store == nil || !sameIssuerServiceSettings(current, next) {
		return nil, ErrIssuerServiceFile
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan, err := next.ConfiguredIssuerPlan()
	if err != nil {
		return nil, err
	}
	raw, err := readIssuerFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	b := &issuerBootstrap{owned: s, borrowed: true}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || d.Decode(&b.document) != nil {
		return nil, ErrIssuerServiceFile
	}
	doc := b.document.Service
	base := s.document
	settings, err := issuerServiceSettings(current)
	if err != nil || s.settings != (registry.Digest{}) && settings != s.settings {
		return nil, ErrIssuerServiceFile
	}
	status, err := s.service.Runtime().Current()
	if err != nil {
		return nil, err
	}
	base.Revision = status.Revision
	if (doc.RegistryDatabase == nil) != (base.RegistryDatabase == nil) ||
		doc.RegistryDatabase != nil && *doc.RegistryDatabase != *base.RegistryDatabase {
		return nil, ErrIssuerServiceFile
	}

	if doc.Revision != base.Revision {
		return nil, registry.ErrConflict
	}
	if doc.ReplicaID != base.ReplicaID || doc.RegistryDirectory != base.RegistryDirectory || doc.RegistryConfiguration != base.RegistryConfiguration ||
		doc.AdmissionWaitSeconds != base.AdmissionWaitSeconds ||
		doc.AdmissionCapacity != base.AdmissionCapacity || len(doc.Administration) != 0 || doc.PendingRevision != nil ||
		b.document.Approval == (registry.Digest{}) || len(doc.Sources) > registry.MaxPlanIssuers ||
		len(doc.TokenManagers) > registry.MaxPlanIssuers || doc.OtherRoles == nil || len(doc.OtherRoles) > registry.MaxPlanBindings {
		return nil, ErrIssuerServiceFile
	}
	head, err := s.store.CurrentRevision()
	if err != nil || head != base.Revision {
		return nil, errors.Join(registry.ErrConflict, err)
	}
	at := time.Now().UTC()
	policy, err := b.document.Policies.Digest(at)
	if err != nil {
		return nil, err
	}
	active, err := storedIssuerPolicies(s.store, head.Candidate, at)
	if err != nil || active.LifetimeSeconds != b.document.Policies.LifetimeSeconds {
		return nil, errors.Join(registry.ErrConflict, err)
	}
	proposal := registry.Proposal{
		Authority:    s.store.AuthorityID(),
		Epoch:        s.store.Epoch(),
		Expected:     head.Number,
		Previous:     head.Candidate,
		Policy:       policy,
		Approval:     b.document.Approval,
		Participants: []uuid.UUID{base.RegistryConfiguration.Site.Domain}, Replicas: b.document.Replicas,
	}
	if expected != (registry.Digest{}) {
		stored, err := s.store.LoadProposal(expected)
		if err != nil {
			return nil, err
		}
		proposal.Spec = plan.Spec()
		want, err := proposal.Digest()
		if err != nil {
			return nil, registry.ErrInvalid
		}
		got, err := stored.Digest()
		if err != nil || want != got {
			return nil, registry.ErrConflict
		}
		proposal.Spec = registry.RevisionSpec{}
	}
	roles := make([]identity.PublicKey, 0, len(doc.OtherRoles))
	for _, raw := range doc.OtherRoles {
		key, err := identity.ParseSPKI(raw)
		if err != nil {
			return nil, ErrIssuerServiceFile
		}
		roles = append(roles, key)
	}
	resources := &LocalIssuerService{pool: s.providerPool()}
	transferred := false
	defer func() {
		if !transferred && !errors.Is(err, issuers.ErrClose) {
			err = errors.Join(err, resources.Close())
		}
	}()
	sources, clearSecrets, err := resources.openSources(ctx, s.store, doc, plan.Spec())
	defer clearSecrets()
	if err != nil {
		return nil, err
	}
	if expected == (registry.Digest{}) {
		b.catalog, expected, err = plan.PrepareRevision(s.store, proposal, sources, roles, at)
	} else {
		b.catalog, err = plan.Prepare(s.store, sources, roles, at)
	}
	if err != nil {
		return nil, err
	}
	if err = b.catalog.OwnResources(resources); err != nil {
		return nil, errors.Join(err, b.catalog.Close())
	}
	transferred = true
	if err = ctx.Err(); err != nil {
		if closeErr := b.catalog.Close(); closeErr != nil {
			return nil, errors.Join(err, issuers.ErrClose, closeErr)
		}
		return nil, err
	}
	b.permit = authority.RevisionPermit{
		Expected: head, Candidate: expected, Approval: proposal.Approval, Epoch: proposal.Epoch,
	}
	b.candidate = authority.IssuerCandidate{
		Keys:     b.catalog,
		Policies: b.document.Policies,
		Activation: registry.Activation{
			Authority:  proposal.Authority,
			Epoch:      proposal.Epoch,
			Expected:   head,
			Candidate:  expected,
			Approval:   proposal.Approval,
			Policy:     policy,
			OtherRoles: roles,
		},
	}
	return b, nil
}
