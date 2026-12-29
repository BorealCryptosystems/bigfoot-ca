// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// MTCIdentity describes public identities read from an already opened journal
// and its durable authority role. Domain identifies the journal or family,
// not the CA. A family uses its first origin, never its mutable current log.
// Keys include their algorithm parameters; no private material is accepted.
type MTCIdentity struct {
	Domain    uuid.UUID
	Authority uuid.UUID
	CAID      []byte
	MirrorID  []byte
	LogNumber uint16
	// LastLogNumber and FamilyHash are both zero for a single journal. A
	// family starts at one and binds the catalog's immutable identity hash.
	LastLogNumber uint16
	FamilyHash    [32]byte
	Origin        string
	CA            identity.PublicKey
	Mirror        identity.PublicKey
}

// MTCParticipant observes only its MTC journal and authority store. The trusted
// adapter must recheck their durable identity on every call and report closure
// or substitution. It must not open another handle, initialize state or make
// network calls. Returning an identity does not grant permission to append.
// The adapter must validate the protocol's allowed key profiles and parameters.
// Errors are propagated to the operator and must not contain secrets.
type MTCParticipant interface {
	MTCIdentity() (MTCIdentity, error)
}

type mtcJournalIdentity interface {
	Identity() (ledger.JournalIdentity, error)
}

type mtcRegistryParticipant struct {
	store    *authoritydb.DB
	journal  mtcJournalIdentity
	family   *ledger.NoSQLFamily
	role     []byte
	identity MTCIdentity
}

// MTCParticipant observes the already initialized MTC authority before Run.
// It borrows only this authority's nosql owner and journal; it never creates a
// second database handle or acquires signing or append permission. Stop the
// services before closing their stores. The participant reports later closure
// or changes to the durable role. It cannot be sent over a remote API.
func (ca *CA) MTCParticipant() (MTCParticipant, error) {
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
	return newMTCStoreParticipant(store, ca.config, opened, options)
}

func newMTCStoreParticipant(store *authoritydb.DB, cfg *config.Config, opened *mtcruntime.Runtime, options mtcOptions) (*mtcRegistryParticipant, error) {
	if store == nil || cfg == nil || cfg.MTC == nil || cfg.AuthorityConfig == nil || opened == nil {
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
	if role.AuthorityID != cfg.AuthorityConfig.AuthorityID ||
		role.ProvisionerID != cfg.MTC.ProvisionerID ||
		!bytes.Equal(role.CAID, trust.CAID) || !bytes.Equal(role.MirrorID, trust.MirrorID) ||
		!bytes.Equal(role.CAPublicHash, caHash[:]) || !bytes.Equal(role.MirrorPublicHash, mirrorHash[:]) ||
		role.LastLogNumber != cfg.MTC.LastLogNumber {
		return nil, errMTCServices
	}
	var family *ledger.NoSQLFamily
	var binding ledger.NoSQLFamilyIdentity
	if role.LastLogNumber == 0 {
		if role.LogNumber != trust.LogNumber || role.Origin != observed.Origin {
			return nil, errMTCServices
		}
	} else {
		family, binding, journal, err = bindMTCFamilyParticipant(store, cfg.MTC, opened, role, trust.LogNumber)
		if err != nil {
			return nil, err
		}
		observed, err = journal.Identity()
		if err != nil {
			return nil, err
		}
	}
	return &mtcRegistryParticipant{
		store:   store,
		journal: journal,
		family:  family,
		role:    slices.Clone(raw),
		identity: MTCIdentity{
			Domain:        observed.Domain,
			Authority:     authority,
			CAID:          slices.Clone(role.CAID),
			MirrorID:      slices.Clone(role.MirrorID),
			LogNumber:     role.LogNumber,
			LastLogNumber: role.LastLogNumber,
			FamilyHash:    binding.Hash,
			Origin:        observed.Origin,
			CA:            caKey,
			Mirror:        mirrorKey,
		},
	}, nil
}

func (p *mtcRegistryParticipant) MTCIdentity() (MTCIdentity, error) {
	if p == nil || p.store == nil || p.journal == nil {
		return MTCIdentity{}, fmt.Errorf("MTC participant is unavailable: %w", errMTCServices)
	}
	raw, err := p.store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return MTCIdentity{}, fmt.Errorf("MTC participant authority role is unavailable: %w", errMTCServices)
	}
	if !bytes.Equal(raw, p.role) {
		return MTCIdentity{}, fmt.Errorf("MTC participant authority role changed: %w", errMTCServices)
	}
	if p.family != nil {
		binding, _, err := p.family.Current(context.Background())
		if err != nil || binding.Domain != p.identity.Domain || binding.Hash != p.identity.FamilyHash {
			return MTCIdentity{}, fmt.Errorf("MTC participant family changed or is unavailable: %w", errMTCServices)
		}
	}
	observed, err := p.journal.Identity()
	if err != nil || observed.Domain != p.identity.Domain || observed.Origin != p.identity.Origin {
		return MTCIdentity{}, fmt.Errorf("MTC participant journal identity changed or is unavailable: %w", errMTCServices)
	}
	id := p.identity
	id.CAID = slices.Clone(id.CAID)
	id.MirrorID = slices.Clone(id.MirrorID)
	return id, nil
}
