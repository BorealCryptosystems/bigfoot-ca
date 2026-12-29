// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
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
	FamilyHash    Digest
	Origin        string
	CA            identity.PublicKey
	Mirror        identity.PublicKey
}

// MTCParticipant borrows the real journal and authority store. The trusted
// adapter must recheck their durable identity on every call and report closure
// or substitution. It must not open another handle, initialize state or make
// network calls. Returning an identity does not grant permission to append.
// The adapter must validate the protocol's allowed key profiles and parameters.
// Errors are propagated to the operator and must not contain secrets.
type MTCParticipant interface {
	MTCIdentity() (MTCIdentity, error)
}

type mtcParticipant struct {
	source    MTCParticipant
	identity  MTCIdentity
	snapshot  Digest
	immutable Digest
}

type mtcRoleRecord struct {
	Role     string
	Material []byte
}

func readMTCParticipant(source MTCParticipant) (mtcParticipant, error) {
	if source == nil {
		return mtcParticipant{}, ErrInvalid
	}
	id, err := source.MTCIdentity()
	if err != nil {
		return mtcParticipant{}, errors.Join(ErrStore, err)
	}
	if id.Domain == uuid.Nil || id.Authority == uuid.Nil || id.LogNumber == 0 {
		return mtcParticipant{}, ErrInvalid
	}
	if id.LastLogNumber == 0 && present(id.FamilyHash) ||
		id.LastLogNumber != 0 && (id.LogNumber != 1 || id.LastLogNumber <= 1 || !present(id.FamilyHash)) {
		return mtcParticipant{}, ErrInvalid
	}
	origin, err := certificate.LogOrigin(id.CAID, id.LogNumber)
	if err != nil || origin != id.Origin || bytes.Equal(id.CAID, id.MirrorID) {
		return mtcParticipant{}, ErrInvalid
	}
	if _, err := certificate.Name(id.MirrorID); err != nil {
		return mtcParticipant{}, ErrInvalid
	}
	ca, err := identity.ParseSPKI(id.CA.RawDER())
	if err != nil {
		return mtcParticipant{}, ErrInvalid
	}
	mirror, err := identity.ParseSPKI(id.Mirror.RawDER())
	if err != nil {
		return mtcParticipant{}, ErrInvalid
	}
	shared, err := ca.SharesMaterial(mirror)
	if err != nil || shared {
		return mtcParticipant{}, ErrInvalid
	}
	id.CAID = slices.Clone(id.CAID)
	id.MirrorID = slices.Clone(id.MirrorID)
	id.CA, id.Mirror = ca, mirror
	immutable := publicHash(struct {
		Domain, Authority uuid.UUID
		CAID              []byte
		LogNumber         uint16
		Origin            string
		CA                []byte
	}{
		Domain:    id.Domain,
		Authority: id.Authority,
		CAID:      id.CAID,
		LogNumber: id.LogNumber,
		Origin:    id.Origin,
		CA:        ca.Canonical(),
	})
	if id.LastLogNumber != 0 {
		// Preserve the single-journal digest exactly. Only families add their
		// configured range and durable binding; the current log is excluded.
		immutable = publicHash(struct {
			Journal       Digest
			LastLogNumber uint16
			FamilyHash    Digest
		}{
			Journal:       immutable,
			LastLogNumber: id.LastLogNumber,
			FamilyHash:    id.FamilyHash,
		})
	}
	snapshot := publicHash(struct {
		Immutable Digest
		MirrorID  []byte
		Mirror    []byte
	}{
		Immutable: immutable,
		MirrorID:  id.MirrorID,
		Mirror:    mirror.Canonical(),
	})
	if !present(immutable) || !present(snapshot) {
		return mtcParticipant{}, ErrInvalid
	}
	return mtcParticipant{
		source:    source,
		identity:  id,
		snapshot:  snapshot,
		immutable: immutable,
	}, nil
}

// NewGuardWithMTC adds real MTC journals to the fixed set of local domains.
// Install it before serving. All journal identities are rechecked at guard
// validation boundaries; their public signing material is permanently excluded
// from X.509 roles in every registry. Failed installation grants no rights and
// may leave conservative public reservations. Reopen the same complete set.
// This constructor does not start services, append or coordinate processes.
func NewGuardWithMTC(stores []*Store, participants []MTCParticipant, wait time.Duration, capacity int) (*Guard, error) {
	return newGuard(stores, participants, wait, capacity)
}

func (g *Guard) collectMTC(participants []MTCParticipant) error {
	if len(g.stores)+len(participants) > MaxPlanIssuers {
		return ErrInvalid
	}
	for _, source := range participants {
		p, err := readMTCParticipant(source)
		if err != nil {
			return err
		}
		if slices.Contains(g.domains, p.identity.Domain) {
			return ErrConflict
		}
		for _, other := range g.mtc {
			if !distinctMTCIdentities(p.identity, other.identity) {
				return ErrConflict
			}
		}
		g.domains = append(g.domains, p.identity.Domain)
		g.mtc = append(g.mtc, p)
	}
	slices.SortFunc(g.domains, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return nil
}

func distinctMTCIdentities(a, b MTCIdentity) bool {
	if a.Origin == b.Origin || bytes.Equal(a.CAID, b.MirrorID) || bytes.Equal(a.MirrorID, b.CAID) {
		return false
	}
	if bytes.Equal(a.CAID, b.CAID) && !bytes.Equal(a.CA.Canonical(), b.CA.Canonical()) {
		return false
	}
	if bytes.Equal(a.CAID, b.CAID) {
		lastA, lastB := a.LastLogNumber, b.LastLogNumber
		if lastA == 0 {
			lastA = a.LogNumber
		}
		if lastB == 0 {
			lastB = b.LogNumber
		}
		if a.LogNumber <= lastB && b.LogNumber <= lastA {
			return false
		}
	}
	return !bytes.Equal(a.MirrorID, b.MirrorID) || bytes.Equal(a.Mirror.Canonical(), b.Mirror.Canonical())
}

func (g *Guard) checkMTCParticipants() error {
	for _, expected := range g.mtc {
		current, err := readMTCParticipant(expected.source)
		if err != nil {
			return err
		}
		if current.snapshot != expected.snapshot {
			return ErrConflict
		}
	}
	return nil
}

// An independently changed mirror is permitted only on a new guard lifetime
// and after its adapter accepts the new durable authority role. The CA binding
// remains immutable. Old role reservations are deliberately retained.
func (g *Guard) bindMTC(s *Store, tx transaction, initialize, writeRecords bool) error {
	if err := g.checkMTCParticipants(); err != nil {
		return err
	}
	for _, p := range g.mtc {
		key := s.config.index("mtc-participant", p.identity.Domain[:])
		current, err := read[Digest](tx, key)
		if err == ErrMissing && initialize {
			if writeRecords {
				if err := insert(tx, key, p.immutable); err != nil {
					return err
				}
			}
		} else if err != nil || current != p.immutable {
			return ErrConflict
		}
		for _, role := range []struct {
			name string
			id   []byte
			key  identity.PublicKey
		}{
			{name: "mtc-ca", id: p.identity.CAID, key: p.identity.CA},
			{name: "mtc-mirror", id: p.identity.MirrorID, key: p.identity.Mirror},
		} {
			if err := s.bindMTCCosigner(tx, role.id, role.key, role.name, writeRecords); err != nil {
				return err
			}
			for _, part := range guardParts(role.key) {
				if err := s.bindMTCMaterial(tx, part, role.name, writeRecords); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Store) bindMTCMaterial(tx transaction, key identity.PublicKey, role string, writeRecords bool) error {
	v, err := s.guard(tx, key)
	if err != nil {
		return err
	}
	if len(v.Owner) != 0 || v.Count != 0 || v.Version != 0 {
		return ErrConflict
	}
	id := roleDigest(key)
	kind := s.config.index("mtc-role", id[:])
	managed := s.config.index("managed-role", id[:])
	want := mtcRoleRecord{
		Role:     role,
		Material: key.GuardMaterial(),
	}
	current, err := read[mtcRoleRecord](tx, kind)
	if err == ErrMissing {
		if err := requireAbsent(tx, managed); err != nil {
			return err
		}
		if !writeRecords {
			return nil
		}
		if err := insert(tx, kind, want); err != nil {
			return err
		}
		return insert(tx, managed, id)
	}
	if err != nil || current.Role != want.Role || !bytes.Equal(current.Material, want.Material) {
		return ErrConflict
	}
	recorded, err := read[Digest](tx, managed)
	if err != nil || recorded != id {
		return ErrStore
	}
	return nil
}
