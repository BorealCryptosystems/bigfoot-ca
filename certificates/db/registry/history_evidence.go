// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// ImportRevocation applies one authenticated historical decision to a
// previously imported leaf. Import every leaf before applying compromises,
// so earlier uses of a shared key stay discoverable.
func (s *Store) ImportRevocation(r RevocationRequest) error {
	if !s.importing || !r.valid() || r.Authority != s.config.Site.Authority ||
		r.Epoch != s.config.Epoch || r.Revision != s.config.Revision {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		v, err := s.reservation(tx, r.Issuance)
		if err != nil {
			return err
		}
		if !v.Historical {
			return ErrConflict
		}
		if err := s.recordRevocation(tx, r); err != nil {
			return err
		}
		return s.recordImport(tx, importedRevocation)
	})
}

// ImportList preserves the last signed list without treating its presence
// on disk as proof of publication. The offline owner supplies a separately
// established upper bound on numbers consumed, including unpublished ones.
// A fresh higher-numbered publication is required before live issuance.
func (s *Store) ImportList(scope Digest, bound string, der []byte) error {
	if !s.importing || (bound != "0" && !validSerial(bound)) || len(der) > composite.MaxCompositeCRLDERBytes {
		return ErrInvalid
	}
	h, err := s.CRLStatus(scope)
	if err != nil {
		return err
	}
	if h.Phase != CRLSuspended || h.Reserved != "" || bound == "0" && len(der) == 0 {
		return ErrConflict
	}
	var hash Digest
	if len(der) > 0 {
		der = bytes.Clone(der)
		list, err := x509.ParseRevocationList(der)
		if err != nil || list.Number == nil || list.Number.Sign() < 0 || list.Number.BitLen() > 159 ||
			crlLess(bound, list.Number.String()) || uint64(len(list.RevokedCertificateEntries)) > h.Sequence {
			return ErrInvalid
		}
		r := CRLReservation{
			Scope: scope, Owner: h.Policy.Owner, Number: list.Number.String(),
			Sequence: uint64(len(list.RevokedCertificateEntries)), TBSHash: sha256.Sum256(list.RawTBSRevocationList),
		}
		if r.Sequence > 0 {
			page, err := s.CRLDecisions(scope, h.Sequence, r.Sequence-1, 1)
			if err != nil || len(page) != 1 {
				return ErrConflict
			}
			r.Decisions, err = page[0].digest()
			if err != nil {
				return err
			}
		}
		if err := s.verifyCRL(h.Policy, r, der, list.ThisUpdate); err != nil {
			return err
		}
		hash = sha256.Sum256(der)
	}
	return s.run(true, func(tx transaction) error {
		current, err := s.crlHead(tx, scope)
		if err != nil {
			return err
		}
		if current.Change != h.Change {
			return ErrConflict
		}
		if len(der) > 0 {
			if err := s.saveList(tx, der); err != nil {
				return err
			}
			if err := insert(tx, s.config.index("import-list", scope[:]), hash); err != nil {
				return err
			}
		}
		// A legacy authority starts at zero. In the live protocol the
		// first reservable number is one, including after importing zero.
		if bound != "0" {
			current.Reserved = bound
		}
		current.Phase = CRLRepublishing
		return s.updateCRL(tx, current)
	})
}

// ImportedList returns the archived signed bytes for an authorized local
// audit. It is never a source of live status or publication.
func (s *Store) ImportedList(scope Digest) ([]byte, error) {
	if !present(scope) || !present(s.config.Site.Source) {
		return nil, ErrInvalid
	}
	var der []byte
	err := s.run(false, func(tx transaction) error {
		fingerprint, err := read[Digest](tx, s.config.index("import-list", scope[:]))
		if err != nil {
			return err
		}
		der, err = s.loadList(tx, fingerprint)
		return err
	})
	if err != nil {
		return nil, err
	}
	return der, nil
}

// ArchiveKind identifies a public reconciliation record. Payloads are
// prepared by the authenticated offline importer, never by a network peer.
type ArchiveKind string

const (
	OrderArchive     ArchiveKind = "order"
	OperationArchive ArchiveKind = "operation"
	InventoryArchive ArchiveKind = "inventory"
)

func (k ArchiveKind) valid() bool {
	return k == OrderArchive || k == OperationArchive || k == InventoryArchive
}

type archiveEntry struct {
	Source      Digest
	Kind        ArchiveKind
	Key         Digest
	Fingerprint Digest
	Payload     []byte
}

// ImportEvidence inserts one bounded public JSON object. The trusted local
// caller supplies a typed, validated record without tokens or secret fields.
func (s *Store) ImportEvidence(kind ArchiveKind, key Digest, payload []byte) error {
	if !s.importing || !kind.valid() || !present(key) || len(payload) < 2 ||
		len(payload) > maxDER || payload[0] != '{' || !json.Valid(payload) {
		return ErrInvalid
	}
	entry := archiveEntry{
		Source: s.config.Site.Source, Kind: kind, Key: key,
		Payload: bytes.Clone(payload), Fingerprint: sha256.Sum256(payload),
	}
	return s.run(true, func(tx transaction) error {
		if err := insert(tx, s.config.index("import-evidence", []byte(kind), key[:]), entry); err != nil {
			return err
		}
		switch kind {
		case OrderArchive:
			return s.recordImport(tx, importedOrder)
		case OperationArchive:
			return s.recordImport(tx, importedOperation)
		case InventoryArchive:
			return s.recordImport(tx, importedInventory)
		default:
			return ErrInvalid
		}
	})
}

// ImportedEvidence returns an owned copy, after caller authorization.
// Missing records never constitute proof that an operation had no effect.
func (s *Store) ImportedEvidence(kind ArchiveKind, key Digest) ([]byte, error) {
	if !kind.valid() || !present(key) || !present(s.config.Site.Source) {
		return nil, ErrInvalid
	}
	var payload []byte
	err := s.run(false, func(tx transaction) error {
		entry, err := read[archiveEntry](tx, s.config.index("import-evidence", []byte(kind), key[:]))
		if err != nil {
			return err
		}
		if entry.Source != s.config.Site.Source || entry.Kind != kind || entry.Key != key ||
			sha256.Sum256(entry.Payload) != entry.Fingerprint || !json.Valid(entry.Payload) {
			return ErrStore
		}
		payload = entry.Payload
		return nil
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// ImportRevocationOnly preserves an irreversible restriction on the whole
// generation, including recertifications of its key.
func (s *Store) ImportRevocationOnly(path Path, spki Digest) error {
	if !s.importing || !present(spki) {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		chain, err := s.chain(tx, path)
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
		if err != nil || sha256.Sum256(cert.RawSubjectPublicKeyInfo) != spki {
			return ErrConflict
		}
		return insert(tx, s.config.index("import-revocation-only", path.Generation[:]), path)
	})
}

func (s *Store) checkImportedRole(tx transaction, id uuid.UUID) error {
	if !present(s.config.Site.Source) {
		return nil
	}
	p, err := read[Path](tx, s.config.index("import-revocation-only", id[:]))
	if err == ErrMissing {
		return nil
	}
	if err != nil || p.Generation != id || !present(p.Version) || !present(p.Chain) {
		return ErrStore
	}
	return ErrConflict
}

// CheckImportedCounts compares a fresh conversion with the independently
// enumerated obligations. It is only meaningful before the first live use.
func (s *Store) CheckImportedCounts(generation uuid.UUID, scope Digest, leaves, revocations uint64, restricted bool) error {
	if !present(s.config.Site.Source) || !validID(generation) || !present(scope) {
		return ErrInvalid
	}
	return s.run(false, func(tx transaction) error {
		o, err := s.obligations(tx, generation)
		if err != nil {
			return err
		}
		if o.Reserved != leaves || o.Fulfilled != leaves || o.BeforeScope != 0 || o.Scope != scope {
			return ErrConflict
		}
		h, err := s.crlHead(tx, scope)
		if err != nil {
			return err
		}
		if h.Policy.Owner.Generation != generation || h.Sequence != revocations || h.Phase != CRLRepublishing ||
			h.Pending != nil || h.Published != (CRLProof{}) || h.Recovery != s.config.Site.Attempt {
			return ErrConflict
		}
		role := s.checkImportedRole(tx, generation)
		if restricted && role == ErrConflict {
			return nil
		}
		if restricted || role != nil {
			return ErrConflict
		}
		return nil
	})
}
