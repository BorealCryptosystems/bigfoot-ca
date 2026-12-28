// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/google/uuid"
)

type mtcJournalIdentity interface {
	Identity() (ledger.JournalIdentity, error)
}

type mtcRegistryParticipant struct {
	store    *authoritydb.DB
	journal  mtcJournalIdentity
	role     []byte
	identity registry.MTCIdentity
}

// MTCParticipant observes the already initialized MTC authority before Run.
// Supply it to registry.NewGuardWithMTC when installing the local participant
// set. It borrows the authority's nosql owner and journal; it never creates a
// second database handle or acquires signing or append permission. Stop the
// services before closing their stores. The participant reports later closure
// or changes to the durable role. It cannot be sent over a remote API.
func (ca *CA) MTCParticipant() (registry.MTCParticipant, error) {
	if ca == nil || ca.mtc == nil {
		return nil, errMTCServices
	}
	ca.mtc.mu.Lock()
	defer ca.mtc.mu.Unlock()
	if ca.mtc.stopped || ca.mtc.done != nil || ca.mtc.participant == nil {
		return nil, errMTCServices
	}
	if _, err := ca.mtc.participant.MTCIdentity(); err != nil {
		return nil, err
	}
	return ca.mtc.participant, nil
}

// Capture the identity during startup, immediately after the durable role and
// runtime have been checked. A later accessor must not bless changed metadata.
func (ca *CA) newMTCRegistryParticipant(opened *mtcruntime.Runtime, options mtcOptions) (*mtcRegistryParticipant, error) {
	if ca == nil || ca.auth == nil || ca.config == nil || ca.config.MTC == nil ||
		ca.config.AuthorityConfig == nil || opened == nil {
		return nil, errMTCServices
	}
	store, ok := ca.auth.GetDatabase().(*authoritydb.DB)
	if !ok {
		return nil, errMTCServices
	}
	journal, ok := opened.Journal.(mtcJournalIdentity)
	if !ok {
		return nil, errMTCServices
	}
	observed, err := journal.Identity()
	if err != nil {
		return nil, errMTCServices
	}
	raw, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return nil, errMTCServices
	}
	var role authorityRoleRecord
	if err := json.Unmarshal(raw, &role); err != nil || role.Version != 3 || role.Role != string(mtcAuthorityRole) {
		return nil, errMTCServices
	}
	canonical, err := json.Marshal(role)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errMTCServices
	}
	authority, err := uuid.Parse(role.AuthorityID)
	if err != nil || authority == uuid.Nil || authority.String() != role.AuthorityID {
		return nil, errMTCServices
	}
	trust := options.Runtime.Trust
	caKey, mirrorKey, err := certificate.CosignerIdentities(trust.CAPublic, trust.MirrorPublic)
	if err != nil {
		return nil, errMTCServices
	}
	caHash := sha256.Sum256(trust.CAPublic.Bytes())
	mirrorHash := sha256.Sum256(trust.MirrorPublic.Bytes())
	if role.AuthorityID != ca.config.AuthorityConfig.AuthorityID ||
		!bytes.Equal(role.CAID, trust.CAID) || !bytes.Equal(role.MirrorID, trust.MirrorID) ||
		!bytes.Equal(role.CAPublicHash, caHash[:]) || !bytes.Equal(role.MirrorPublicHash, mirrorHash[:]) ||
		role.LogNumber != trust.LogNumber || role.Origin != observed.Origin {
		return nil, errMTCServices
	}
	return &mtcRegistryParticipant{
		store:   store,
		journal: journal,
		role:    slices.Clone(raw),
		identity: registry.MTCIdentity{
			Domain:    observed.Domain,
			Authority: authority,
			CAID:      slices.Clone(role.CAID),
			MirrorID:  slices.Clone(role.MirrorID),
			LogNumber: role.LogNumber,
			Origin:    observed.Origin,
			CA:        caKey,
			Mirror:    mirrorKey,
		},
	}, nil
}

func (p *mtcRegistryParticipant) MTCIdentity() (registry.MTCIdentity, error) {
	if p == nil || p.store == nil || p.journal == nil {
		return registry.MTCIdentity{}, fmt.Errorf("MTC participant is unavailable: %w", errMTCServices)
	}
	raw, err := p.store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return registry.MTCIdentity{}, fmt.Errorf("MTC participant authority role is unavailable: %w", errMTCServices)
	}
	if !bytes.Equal(raw, p.role) {
		return registry.MTCIdentity{}, fmt.Errorf("MTC participant authority role changed: %w", errMTCServices)
	}
	observed, err := p.journal.Identity()
	if err != nil || observed.Domain != p.identity.Domain || observed.Origin != p.identity.Origin {
		return registry.MTCIdentity{}, fmt.Errorf("MTC participant journal identity changed or is unavailable: %w", errMTCServices)
	}
	id := p.identity
	id.CAID = slices.Clone(id.CAID)
	id.MirrorID = slices.Clone(id.MirrorID)
	return id, nil
}
