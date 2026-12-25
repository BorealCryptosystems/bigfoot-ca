// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// CompromiseSource separates local CA authority, subject administration
// and certificate revocation. Callers cannot select a source on mutation.
type CompromiseSource string

const (
	SubjectDeclaration   CompromiseSource = "subject"
	LocalCACompromise    CompromiseSource = "local-ca"
	RevocationCompromise CompromiseSource = "revocation"
)

// CompromiseRef is scoped to the store's authority. For revocations the ID
// is the original issuance ID. Other IDs identify administrative decisions.
type CompromiseRef struct {
	Source CompromiseSource
	ID     uuid.UUID
}

func (ref CompromiseRef) valid() bool {
	return validID(ref.ID) && (ref.Source == SubjectDeclaration || ref.Source == LocalCACompromise || ref.Source == RevocationCompromise)
}

// CompromiseDeclaration is a previously authorized, object-bound decision.
// Actor and Proof are non-secret attribution and evidence digests. Key is
// the exact canonical fingerprint confirmed by the operator. Component is
// zero unless the mandate specifically identifies a verified component.
// KeyVersion comes from the target's KeyStatus at preflight. At is the
// declaration time. UUID, epoch and revision must match the site.
type CompromiseDeclaration struct {
	ID         uuid.UUID
	Authority  uuid.UUID
	Epoch      uint64
	Revision   uint64
	KeyVersion uint64
	Key        Digest
	Component  Digest
	Actor      Digest
	Proof      Digest
	At         time.Time
}

// CompromiseRecord is a permanent local audit record. Do not hand it to
// remote callers. Reading the inventory requires separate authorization.
type CompromiseRecord struct {
	Ref         CompromiseRef
	Declaration CompromiseDeclaration
	SPKI        []byte
	Version     uint64
	Selectors   []Digest
}

func (d CompromiseDeclaration) valid() bool {
	return validID(d.ID) && validID(d.Authority) && validCounter(d.Epoch) && validCounter(d.Revision) &&
		present(d.Key) && present(d.Actor) && present(d.Proof) && !d.At.IsZero() &&
		d.At.Year() >= 1 && d.At.Year() <= 9999 && d.At.Location() == time.UTC
}

// A specified component disables every pair containing it. Do not mark the
// companion itself compromised. An unspecified compromise covers all three
// selectors, including the complete ordered pair.
func compromisedParts(key identity.PublicKey, component Digest) ([]identity.PublicKey, error) {
	if !present(component) {
		return guardParts(key), nil
	}
	var selected []identity.PublicKey
	for _, part := range key.Components() {
		if part.Digest() == component {
			selected = append(selected, part)
		}
	}
	if len(selected) != 1 {
		return nil, ErrInvalid
	}
	return selected, nil
}

func (s *Store) compromise(tx transaction, ref CompromiseRef) (CompromiseRecord, error) {
	if !ref.valid() {
		return CompromiseRecord{}, ErrInvalid
	}
	record, err := read[CompromiseRecord](tx, s.config.index("compromise", []byte(ref.Source), ref.ID[:]))
	if err != nil {
		return CompromiseRecord{}, err
	}
	d := record.Declaration
	rev, _, err := s.active(tx)
	if err != nil {
		return CompromiseRecord{}, err
	}
	if record.Ref != ref || d.ID != ref.ID || !d.valid() || d.Authority != s.config.Site.Authority ||
		d.Epoch > s.config.Epoch || d.Revision > rev.Number || !validCounter(record.Version) || d.KeyVersion >= record.Version {
		return CompromiseRecord{}, ErrStore
	}
	bound, err := read[CompromiseRef](tx, s.config.index("compromise-sequence", number(record.Version)))
	if err != nil || bound != ref {
		return CompromiseRecord{}, ErrStore
	}
	latest, err := read[uint64](tx, s.config.index("compromise-version"))
	if err != nil || !validCounter(latest) || latest < record.Version {
		return CompromiseRecord{}, ErrStore
	}
	key, err := identity.ParseSPKI(record.SPKI)
	if err != nil || key.Digest() != d.Key {
		return CompromiseRecord{}, ErrStore
	}
	parts, err := compromisedParts(key, d.Component)
	if err != nil || len(parts) != len(record.Selectors) {
		return CompromiseRecord{}, ErrStore
	}
	for i, part := range parts {
		if sha256.Sum256(part.GuardMaterial()) != record.Selectors[i] {
			return CompromiseRecord{}, ErrStore
		}
	}
	return record, nil
}

// Compromise resolves a lost response without repeating a declaration.
func (s *Store) Compromise(ref CompromiseRef) (CompromiseRecord, error) {
	var record CompromiseRecord
	err := s.run(false, func(tx transaction) error {
		var err error
		record, err = s.compromise(tx, ref)
		return err
	})
	if err != nil {
		return CompromiseRecord{}, err
	}
	return record, nil
}

// DeclareCompromise blocks a registered subject key. The authenticated
// administrator must hold a mandate for the target and scope. This path
// cannot declare a CA key, even by referring to a component or an alias.
func (s *Store) DeclareCompromise(spki []byte, d CompromiseDeclaration) error {
	return s.declare(spki, d, SubjectDeclaration)
}

// DeclareCACompromise is restricted to a local operator with distinct CA
// incident authority. Never expose it in the remote administration API.
// The key must be the confirmed full SPKI of a pinned or registered CA.
func (s *Store) DeclareCACompromise(spki []byte, d CompromiseDeclaration) error {
	return s.declare(spki, d, LocalCACompromise)
}

func (s *Store) declare(spki []byte, d CompromiseDeclaration, source CompromiseSource) error {
	key, err := identity.ParseSPKI(spki)
	if err != nil || s.importing {
		return ErrInvalid
	}
	return s.withBlock(key, d.Component, func() error {
		return s.run(true, func(tx transaction) error {
			return s.blockKey(tx, key, d, source)
		})
	})
}

// blockRevocation runs inside the revocation transaction. It never calls a
// signer or opens a second transaction. Use only for a keyCompromise reason.
func (s *Store) blockRevocation(tx transaction, id uuid.UUID, at time.Time, actor, proof, component Digest) error {
	v, err := s.reservation(tx, id)
	if err != nil {
		return err
	}
	if _, err := s.result(tx, id); err != nil {
		return err
	}
	key, err := identity.ParseSPKI(v.Request.SPKI)
	if err != nil {
		return ErrStore
	}
	status, err := s.keyStatus(tx, key)
	if err != nil {
		return err
	}
	rev, _, err := s.active(tx)
	if err != nil {
		return err
	}
	d := CompromiseDeclaration{
		KeyVersion: status.Version,
		ID:         id,
		Authority:  s.config.Site.Authority,
		Epoch:      s.config.Epoch,
		Revision:   rev.Number,
		Key:        key.Digest(),
		Component:  component,
		Actor:      actor,
		Proof:      proof,
		At:         at,
	}
	return s.blockKey(tx, key, d, RevocationCompromise)
}

func (s *Store) blockKey(tx transaction, key identity.PublicKey, d CompromiseDeclaration, source CompromiseSource) error {
	d.At = d.At.UTC()
	ref := CompromiseRef{Source: source, ID: d.ID}
	rev, _, err := s.active(tx)
	if err != nil {
		return err
	}
	if !ref.valid() || !d.valid() || d.Authority != s.config.Site.Authority ||
		d.Epoch != s.config.Epoch || d.Revision != rev.Number || d.Key != key.Digest() || s.importing && source != RevocationCompromise {
		return ErrInvalid
	}
	// Check the whole object and its role before narrowing the decision.
	// Reject an unregistered pair assembled from a real key and a decoy.
	if source != LocalCACompromise {
		h, err := read[head](tx, s.config.index("head", []byte("subject"), d.Key[:]))
		if err != nil && err != ErrMissing {
			return err
		}
		if err != nil || !validCounter(h.Count) || !bytes.Equal(h.Material, key.Canonical()) {
			return ErrMissing
		}
	}
	var observed uint64
	for _, part := range guardParts(key) {
		g, err := s.guard(tx, part)
		if err != nil {
			return err
		}
		observed = max(observed, g.Version)
		if source == LocalCACompromise {
			if !bytes.Equal(g.Owner, key.Canonical()) {
				return ErrMissing
			}
		} else if len(g.Owner) != 0 || g.Count == 0 {
			return ErrMissing
		}
	}
	parts, err := compromisedParts(key, d.Component)
	if err != nil {
		return err
	}
	if observed != d.KeyVersion {
		return ErrConflict
	}
	counter := s.config.index("compromise-version")
	latest, err := read[uint64](tx, counter)
	if err != nil && err != ErrMissing {
		return err
	}
	if err == nil && !validCounter(latest) || latest >= math.MaxInt64 {
		return ErrStore
	}
	record := CompromiseRecord{
		Ref:         ref,
		Declaration: d,
		SPKI:        key.RawDER(),
		Version:     latest + 1,
	}
	for _, part := range parts {
		g, err := s.guard(tx, part)
		if err != nil {
			return err
		}
		selector := sha256.Sum256(g.Material)
		if slices.Contains(record.Selectors, selector) || g.Version > latest {
			return ErrStore
		}
		record.Selectors = append(record.Selectors, selector)
		g.Version = record.Version
		g.Last = ref
		if err := s.putGuard(tx, g); err != nil {
			return err
		}
	}
	if err := insert(tx, s.config.index("compromise", []byte(source), d.ID[:]), record); err != nil {
		return err
	}
	if err := insert(tx, s.config.index("compromise-sequence", number(record.Version)), ref); err != nil {
		return err
	}
	return write(tx, counter, record.Version)
}
