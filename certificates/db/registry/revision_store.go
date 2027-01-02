// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Revision identifies an immutable proposal independently of the active
// pointer. Before the first activation Candidate is zero, and Number is
// the initial site revision.
type Revision struct {
	Number    uint64
	Candidate Digest
}

func (s *Store) proposal(tx transaction, ref Digest) (Proposal, error) {
	var p Proposal
	if !present(ref) {
		return p, ErrInvalid
	}
	p, err := readObject[Proposal](tx, s.config.index("proposal", ref[:]))
	if err != nil {
		return Proposal{}, err
	}
	digest, err := p.Digest()
	if err != nil || digest != ref || p.Authority != s.config.Site.Authority || !slices.Contains(p.Participants, s.config.Site.Domain) {
		return Proposal{}, ErrStore
	}
	return p, nil
}

// LoadProposal returns a private copy for inspection, never a signing grant.
func (s *Store) LoadProposal(ref Digest) (Proposal, error) {
	var p Proposal
	err := s.run(false, func(tx transaction) error {
		var err error
		p, err = s.proposal(tx, ref)
		return err
	})
	return p, err
}

func (s *Store) active(tx transaction) (Revision, Proposal, error) {
	idx := s.config.index
	rev, err := read[Revision](tx, idx("active-revision"))
	if err == ErrMissing {
		// An absent pointer must not roll back a previously activated registry
		// to the initial bootstrap state.
		if requireAbsent(tx, idx("activation", number(s.config.Revision+1))) != nil {
			return Revision{}, Proposal{}, ErrStore
		}
		return Revision{Number: s.config.Revision}, Proposal{}, nil
	}
	if err != nil || !validCounter(rev.Number) || rev.Number <= s.config.Revision {
		return Revision{}, Proposal{}, ErrStore
	}
	ref, err := read[Digest](tx, idx("activation", number(rev.Number)))
	if err != nil || ref != rev.Candidate || requireAbsent(tx, idx("activation", number(rev.Number+1))) != nil {
		return Revision{}, Proposal{}, ErrStore
	}
	p, err := s.proposal(tx, ref)
	if err != nil || p.Expected+1 != rev.Number || p.Epoch > s.config.Epoch {
		return Revision{}, Proposal{}, ErrStore
	}
	if p.Expected > s.config.Revision {
		previous, err := read[Digest](tx, idx("activation", number(p.Expected)))
		if err != nil || !present(previous) || previous != p.Previous {
			return Revision{}, Proposal{}, ErrStore
		}
	} else if present(p.Previous) {
		return Revision{}, Proposal{}, ErrStore
	}
	return rev, p, nil
}

// CurrentRevision reads the active pointer without interpreting a staged
// candidate as current. Caller authorization belongs to the local adapter.
func (s *Store) CurrentRevision() (Revision, error) {
	var rev Revision
	err := s.run(false, func(tx transaction) error {
		var err error
		rev, _, err = s.active(tx)
		return err
	})
	return rev, err
}

// CheckSignerAccess refuses a withdrawn generation even through an old
// path. Success only permits preparation, not use of the signer.
func (s *Store) CheckSignerAccess(path Path) error {
	return s.run(false, func(tx transaction) error {
		if _, err := s.chain(tx, path); err != nil {
			return err
		}
		return s.notRetired(tx, path.Generation)
	})
}

func (s *Store) notRetired(tx transaction, id uuid.UUID) error {
	_, current, err := s.active(tx)
	if err != nil {
		return err
	}
	if current.issuer(id).State == decision.Retired {
		return ErrConflict
	}
	return nil
}

func (p Proposal) transition(previous Proposal) error {
	for _, old := range previous.Spec.Issuers {
		id := old.Path.Generation
		next := p.issuer(id)
		if next.KeyRef != old.KeyRef || next.Profile != old.Profile || next.ContinuityFrom != old.ContinuityFrom ||
			present(old.CRLScope) && old.CRLScope != next.CRLScope {
			return ErrConflict
		}
		switch old.State {
		case decision.Prepared:
			if next.State != decision.Prepared && next.State != decision.Active {
				return ErrConflict
			}
		case decision.Active, decision.Restricted:
			if !usableForBinding(next.State) && next.State != decision.RevocationOnly {
				return ErrConflict
			}
		case decision.RevocationOnly:
			reversible := slices.Contains(previous.Reversible, id)
			switch next.State {
			case decision.Retired:
				if p.closure(id) == (Closure{}) || next.Path != old.Path {
					return ErrConflict
				}
			case decision.RevocationOnly:
				if !reversible && slices.Contains(p.Reversible, id) {
					return ErrConflict
				}
			case decision.Active:
				if !reversible {
					return ErrConflict
				}
			default:
				return ErrConflict
			}
		case decision.Retired:
			if next != old || p.closure(id) != previous.closure(id) {
				return ErrConflict
			}
		default:
			return ErrStore
		}
	}
	for _, v := range p.Spec.Issuers {
		// A pre-existing single revocation-only issuer must not be promoted
		// to active, even briefly, in order to establish the initial revision.
		if len(previous.Spec.Issuers) == 0 && len(p.Spec.Issuers) == 1 &&
			v.State == decision.RevocationOnly && len(p.Reversible) == 0 {
			continue
		}
		if previous.issuer(v.Path.Generation).State == 0 && v.State != decision.Prepared && v.State != decision.Active {
			return ErrConflict
		}
	}
	return nil
}

// Preparation validates the requested CA profile against the public DER,
// independently of the later possession test with the configured provider.
func checkProfile(cert *x509.Certificate, want decision.Algorithm) error {
	spki := cert.RawSubjectPublicKeyInfo
	if pub, err := composite.ParseSubjectPublicKeyInfo(spki, derLimits()); err == nil {
		name, err := pub.Profile().Name()
		if err != nil || want != (decision.Algorithm{Name: name}) {
			return ErrConflict
		}
	} else {
		_, actual, err := decision.ParseSingleSigner(spki)
		if err != nil || actual != want {
			return ErrConflict
		}
	}
	return nil
}

type checkedPath struct {
	expires     time.Time
	keys        []identity.PublicKey
	observation ParentEvidence
}

func (s *Store) inspectIssuer(v IssuerSpec, at time.Time) (checkedPath, error) {
	var checked checkedPath
	chain, err := s.LoadPath(v.Path)
	if err != nil {
		return checked, err
	}
	if chain.KeyRef != v.KeyRef {
		return checked, ErrConflict
	}
	for i, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return checked, ErrStore
		}
		if checked.expires.IsZero() || cert.NotAfter.Before(checked.expires) {
			checked.expires = cert.NotAfter
		}
		if i == len(chain.DER)-1 {
			if err = checkProfile(cert, v.Profile); err != nil {
				return checked, err
			}
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return checked, ErrStore
		}
		for _, other := range checked.keys {
			if shares, err := key.SharesMaterial(other); err != nil || shares {
				return checked, ErrConflict
			}
		}
		checked.keys = append(checked.keys, key)
	}
	if v.State == decision.Retired {
		return checked, nil
	}
	if len(chain.DER) == 1 {
		if v.MaxAgeSeconds != 0 {
			return checked, ErrConflict
		}
	} else {
		checked.observation, _, err = s.ParentStatus(v.Path)
		if err != nil {
			return checked, err
		}
		if checked.observation.MaxAgeSeconds != v.MaxAgeSeconds {
			return checked, ErrConflict
		}
	}
	fresh, err := s.CheckParent(v.Path, at)
	if err != nil {
		return checked, err
	}
	if !fresh && v.State != decision.RevocationOnly {
		return checked, ErrConflict
	}
	return checked, nil
}

func (s *Store) recheckIssuer(tx transaction, v IssuerSpec, checked checkedPath, at time.Time) error {
	chain, err := s.chain(tx, v.Path)
	if err != nil {
		return err
	}
	if chain.KeyRef != v.KeyRef || len(checked.keys) != len(chain.DER) {
		return ErrConflict
	}
	if v.State == decision.Retired {
		return nil
	}
	if at.After(checked.expires) {
		return ErrConflict
	}
	if len(chain.DER) > 1 {
		status, err := read[ParentEvidence](tx, s.config.index("parent-status", v.Path.Version[:]))
		if err != nil || status != checked.observation || status.Revoked {
			return ErrConflict
		}
		if status.MaxAgeSeconds != 0 && v.State != decision.RevocationOnly && !status.Fresh(at) {
			return ErrConflict
		}
		raw, err := s.loadList(tx, status.Fingerprint)
		if err != nil || len(raw) != status.Size || sha256.Sum256(raw) != status.Fingerprint {
			return ErrStore
		}
	}
	for _, key := range checked.keys {
		status, err := s.keyStatus(tx, key)
		if err != nil {
			return err
		}
		if status.Blocked {
			return ErrConflict
		}
	}
	return nil
}

// referenceTime treats the caller timestamp as the start of preparation,
// never as proof of the current time. A future start or a backwards clock
// within a preparation fails closed. Freshness and expiry use registry time.
func (s *Store) referenceTime(start time.Time) (time.Time, error) {
	if start.IsZero() || start.Year() < 1 || start.Year() > 9999 {
		return time.Time{}, ErrInvalid
	}
	now := s.now().UTC()
	if now.Before(start) || now.Year() > 9999 {
		return time.Time{}, ErrConflict
	}
	return now, nil
}

// PrepareRevision persists only a proposal. No rights, active pointer,
// route, publication or key ownership change on this path. Independently
// authorized proposals can compete for the same expected revision. They
// must be compared and rechecked again when activating exactly one.
// at is the caller's operation start. The store measures its own time
// before inspecting credentials and again in the write transaction.
func (s *Store) PrepareRevision(p Proposal, at time.Time) (Digest, error) {
	if s.importing || at.IsZero() {
		return Digest{}, ErrInvalid
	}
	ref, err := p.Digest()
	if err != nil {
		return Digest{}, err
	}
	if p.Authority != s.config.Site.Authority || p.Epoch != s.config.Epoch || !slices.Contains(p.Participants, s.config.Site.Domain) {
		return Digest{}, ErrConflict
	}
	fixed := p.clone()
	checkedDigest, err := fixed.Digest()
	if err != nil || checkedDigest != ref {
		return Digest{}, ErrInvalid
	}
	started, err := s.referenceTime(at)
	if err != nil {
		return Digest{}, err
	}
	checked, err := s.inspectPlan(fixed, started)
	if err != nil {
		return Digest{}, err
	}
	obj, err := s.stageJSON(context.Background(), fixed)
	if err != nil {
		return Digest{}, err
	}
	err = s.run(true, func(tx transaction) error {
		now, err := s.referenceTime(started)
		if err != nil {
			return err
		}
		if err := s.checkRevision(tx, fixed, ref, checked, now); err != nil {
			return err
		}
		return obj.publish(tx, s.config.index("proposal", ref[:]))
	})
	if err = obj.finish(err); err != nil {
		return Digest{}, err
	}
	return ref, nil
}

func (s *Store) inspectPlan(p Proposal, at time.Time) (map[uuid.UUID]checkedPath, error) {
	paths := make(map[uuid.UUID]checkedPath)
	for _, v := range p.Spec.Issuers {
		c, err := s.inspectIssuer(v, at)
		if err != nil {
			return nil, err
		}
		paths[v.Path.Generation] = c
	}
	// Common offline parents are legitimate. A managed issuer may not
	// itself be the parent of another managed issuer, including via an alias.
	for id, a := range paths {
		for other, b := range paths {
			if other == id {
				continue
			}
			for _, key := range b.keys {
				if shared, err := a.keys[len(a.keys)-1].SharesMaterial(key); err != nil || shared {
					return nil, ErrConflict
				}
			}
		}
	}
	return paths, nil
}

func (s *Store) checkRevision(tx transaction, p Proposal, ref Digest, checked map[uuid.UUID]checkedPath, at time.Time) error {
	head, prev, err := s.active(tx)
	if err != nil {
		return err
	}
	if head.Number != p.Expected || head.Candidate != p.Previous || p.Epoch != s.config.Epoch ||
		p.Authority != s.config.Site.Authority || !slices.Contains(p.Participants, s.config.Site.Domain) {
		return ErrConflict
	}
	primary, err := read[uuid.UUID](tx, s.config.index("primary"))
	if err != nil || p.issuer(primary).State == 0 {
		return ErrConflict
	}
	if err = s.checkPlanVersion(tx, p, ref); err != nil {
		return err
	}
	if err = p.transition(prev); err != nil {
		return err
	}
	for _, v := range p.Spec.Issuers {
		id := v.Path.Generation
		if v.State != decision.RevocationOnly && v.State != decision.Retired {
			if err := s.checkImportedRole(tx, id); err != nil {
				return err
			}
		}
		if err = s.recheckIssuer(tx, v, checked[id], at); err != nil {
			return err
		}
		if v.State == decision.Retired {
			if prev.issuer(id).State != decision.Retired {
				if err = s.checkClosure(tx, id, v.CRLScope, at); err != nil {
					return err
				}
			}
			continue
		}
		if v.ContinuityFrom != uuid.Nil && (prev.issuer(id).State == 0 || prev.issuer(id).State == decision.Prepared) {
			source := p.issuer(v.ContinuityFrom)
			dossier, err := read[continuityReceipt](tx, s.config.index("continuity", id[:], ref[:]))
			if err != nil {
				return err
			}
			if source.Path != dossier.Source || source.CRLScope != dossier.SourceScope ||
				source.State == decision.Retired || source.State == decision.Prepared ||
				dossier.Mode == ContinuousList && v.State == decision.Active && source.State != decision.RevocationOnly {
				return ErrConflict
			}
			if err = s.recheckContinuity(tx, v.Path, v.ContinuityFrom, v.CRLScope, ref, at); err != nil {
				return err
			}
			continue
		}
		if err = s.checkDNAuthority(tx, id); err != nil {
			return err
		}
		if err = s.revisionScope(tx, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) revisionScope(tx transaction, v IssuerSpec) error {
	registered, err := read[Digest](tx, s.config.index("crl-owner", v.Path.Generation[:]))
	if err == ErrMissing && !present(v.CRLScope) {
		return nil
	}
	if err != nil {
		return err
	}
	if registered != v.CRLScope {
		return ErrConflict
	}
	head, err := s.crlHead(tx, registered)
	if err != nil {
		return err
	}
	if !s.scopeMember(tx, head, v.Path.Generation) || head.Phase != CRLOpen {
		return ErrConflict
	}
	if head.Policy.Owner.Generation != v.Path.Generation {
		if v.State != decision.RevocationOnly {
			return ErrConflict
		}
		return nil
	}
	if head.Policy.Owner != v.Path && head.Pending != nil {
		return ErrConflict
	}
	return nil
}

// PathChange reports the distinct dimensions of a rotation. A change of
// direct parent can coincide with a change of anchor and recertification.
// The parent is identified by its effective public key, not its name.
type PathChange struct {
	NewGeneration bool
	Recertified   bool
	NewParent     bool
	NewAnchor     bool
	NewChain      bool
}

// ComparePaths resolves both complete archived paths, including inactive
// versions. It never infers trust from a chain supplied by a client.
func (s *Store) ComparePaths(old, next Path) (PathChange, error) {
	a, err := s.LoadPath(old)
	if err != nil {
		return PathChange{}, err
	}
	b, err := s.LoadPath(next)
	if err != nil {
		return PathChange{}, err
	}
	parent := func(chain Chain) (Digest, error) {
		if len(chain.DER) == 1 {
			return Digest{}, nil
		}
		cert, err := x509.ParseCertificate(chain.DER[len(chain.DER)-2])
		if err != nil {
			return Digest{}, ErrStore
		}
		pub, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return Digest{}, ErrStore
		}
		return pub.Digest(), nil
	}
	x, err := parent(a)
	if err != nil {
		return PathChange{}, err
	}
	y, err := parent(b)
	if err != nil {
		return PathChange{}, err
	}
	return PathChange{
		NewGeneration: old.Generation != next.Generation,
		Recertified:   old.Generation == next.Generation && old.Version != next.Version,
		NewParent:     x != y,
		NewAnchor:     !bytes.Equal(a.DER[0], b.DER[0]),
		NewChain:      old.Chain != next.Chain,
	}, nil
}

// CheckRevisionBase rejects stale proposals before credentials are opened.
// It provides no lock or authorization. PrepareRevision repeats the check
// under the store's writer lock.
func (s *Store) CheckRevisionBase(p Proposal) error {
	if err := p.validate(true); err != nil {
		return err
	}
	if s.importing || p.Authority != s.config.Site.Authority || p.Epoch != s.config.Epoch ||
		!slices.Contains(p.Participants, s.config.Site.Domain) {
		return ErrConflict
	}
	return s.run(false, func(tx transaction) error {
		head, prev, err := s.active(tx)
		if err != nil {
			return err
		}
		if p.Expected != head.Number || p.Previous != head.Candidate {
			return ErrConflict
		}
		if p.Plan != nil {
			ref, err := p.Digest()
			if err != nil {
				return err
			}
			if err = s.checkPlanVersion(tx, p, ref); err != nil {
				return err
			}
		}
		return p.transition(prev)
	})
}

// AuthorityID returns the immutable identifier pinned when opening the site.
// It does not indicate whether the store is open or the caller is authorized.
func (s *Store) AuthorityID() uuid.UUID {
	return s.config.Site.Authority
}
