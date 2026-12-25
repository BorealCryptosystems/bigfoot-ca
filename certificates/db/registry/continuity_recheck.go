// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// The generation's archived path can be checked without granting it the
// source name. Revalidate only the preflight's read set in the transaction.
func (s *Store) continuityParent(tx transaction, p Path, hash Digest, at time.Time) error {
	c, err := s.chain(tx, p)
	if err != nil {
		return err
	}
	if len(c.DER) == 1 && !present(hash) {
		return nil
	}
	row, err := read[ParentEvidence](tx, s.config.index("parent-status", p.Version[:]))
	if err != nil || !present(hash) || row.Version != p.Version || row.Fingerprint != hash ||
		row.Revoked || at.Before(row.Checked) || row.MaxAgeSeconds != 0 && !row.Fresh(at) {
		return ErrConflict
	}
	return nil
}

func (s *Store) continuitySource(tx transaction, v continuityReceipt, at time.Time) error {
	active, _, err := s.active(tx)
	if err != nil {
		return err
	}
	if v.Authority != s.config.Site.Authority || v.Epoch != s.config.Epoch || v.Revision != active.Number ||
		!present(v.Evidence) || !present(v.Inventory) || !present(v.TrialLeaf) || !present(v.TrialList) ||
		!validSerial(v.TrialSerial) || !validID(v.Source.Generation) || v.Source.Generation == v.Target.Generation ||
		v.Checked.IsZero() || at.Before(v.Checked) || !at.Before(v.Until) {
		return ErrConflict
	}
	if err := s.crlKey(tx, v.Source); err != nil {
		return err
	}
	if err := s.continuityParent(tx, v.Source, v.SourceParent, at); err != nil {
		return err
	}
	chain, err := s.chain(tx, v.Source)
	if err != nil {
		return err
	}
	cert, key, err := continuityCert(chain)
	if err != nil {
		return err
	}
	g, err := s.guard(tx, key)
	if err != nil || g.Version != 0 || g.Count != v.Uses || !bytes.Equal(g.Owner, key.Canonical()) {
		return ErrConflict
	}
	idx := s.config.index
	source, err := read[generation](tx, idx("generation", v.Source.Generation[:]))
	if err != nil || sha256.Sum256(source.Name) != v.Name || !bytes.Equal(source.Key, key.Canonical()) ||
		sha256.Sum256(cert.Raw) != v.Source.Version {
		return ErrStore
	}
	o, err := s.obligations(tx, v.Source.Generation)
	if err != nil || o.Scope != v.SourceScope || o.Reserved != v.Issuances || o.Fulfilled != o.Reserved {
		return ErrConflict
	}
	if err = requireAbsent(tx, idx("issuer-trial-serial", v.Name[:], []byte(v.TrialSerial))); err != nil {
		return err
	}
	if err = requireAbsent(tx, idx("serial", []byte(v.TrialSerial))); err != nil {
		return err
	}
	if err = requireAbsent(tx, idx("issuer-serial", v.Name[:], []byte(v.TrialSerial))); err != nil {
		return err
	}
	h, err := s.crlHead(tx, v.SourceScope)
	if err != nil || h.Policy.Owner != v.Source ||
		h.Phase != CRLOpen || h.Pending != nil || h.Published.Number == "" || h.Published.Covered != h.Sequence ||
		(h.Change != v.SourceChange || h.Published.Number != h.Reserved) && !s.continuityCharge(tx, v, h) || v.Policy.Owner != v.Target {
		return ErrConflict
	}
	if _, err = v.Policy.reference(s.config); err != nil {
		return ErrStore
	}
	switch v.Mode {
	case ContinuousList:
		old := v.Policy
		old.Owner = v.Source
		origin, err := s.scopeOrigin(tx, v.Source.Generation, v.SourceScope)
		if err != nil {
			return err
		}
		old.Owner.Generation = origin
		ref, err := old.reference(s.config)
		if err != nil || ref != v.SourceScope || ref != v.Scope {
			return ErrConflict
		}
	case PartitionedLists:
		ref, err := v.Policy.reference(s.config)
		if err != nil || ref != v.Scope || ref == h.Scope {
			return ErrConflict
		}
		for _, u := range v.Policy.urls() {
			d := sha256.Sum256([]byte(u))
			if err = requireAbsent(tx, idx("crl-url", d[:])); err != nil {
				return err
			}
		}
	default:
		return ErrConflict
	}
	return nil
}

// RecheckContinuity validates an archived receipt for exactly one proposed
// revision and pair. This read-only check never transfers a publication
// owner or activates a key. A stale proof must be prepared again.
func (s *Store) RecheckContinuity(target Path, from uuid.UUID, scope, candidate Digest, at time.Time) error {
	at, err := s.referenceTime(at)
	if err != nil {
		return err
	}
	if ok, err := s.CheckParent(target, at); err != nil || !ok {
		return ErrConflict
	}
	return s.run(false, func(tx transaction) error {
		now, err := s.referenceTime(at)
		if err != nil {
			return err
		}
		return s.recheckContinuity(tx, target, from, scope, candidate, now)
	})
}

func (s *Store) recheckContinuity(tx transaction, target Path, from uuid.UUID, scope, candidate Digest, at time.Time) error {
	if s.importing || at.IsZero() || !validID(from) || !validID(target.Generation) || !present(scope) || !present(candidate) {
		return ErrInvalid
	}
	idx := s.config.index
	v, err := read[continuityReceipt](tx, idx("continuity", target.Generation[:], candidate[:]))
	if err != nil {
		return err
	}
	if v.Target != target || v.Source.Generation != from || v.Scope != scope || v.Candidate != candidate {
		return ErrConflict
	}
	if err = s.continuitySource(tx, v, at); err != nil {
		return err
	}
	if err = s.continuityParent(tx, target, v.Parent, at); err != nil {
		return err
	}
	chain, err := s.chain(tx, target)
	if err != nil || chain.KeyRef != v.KeyRef {
		return ErrConflict
	}
	current, err := read[generation](tx, idx("generation", target.Generation[:]))
	if err != nil || sha256.Sum256(current.Name) != v.Name {
		return ErrStore
	}
	for i, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ErrStore
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return ErrStore
		}
		status, err := s.keyStatus(tx, key)
		if err != nil || status.Blocked {
			return ErrConflict
		}
		if i == len(chain.DER)-1 && !bytes.Equal(key.Canonical(), current.Key) {
			return ErrStore
		}
	}
	return nil
}
