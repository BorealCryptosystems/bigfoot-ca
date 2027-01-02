// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// acmeReplacementGroup resolves the predecessor independently at selection
// and signing. An order cannot supply a group or change the receipt owner.
func (s *Store) acmeReplacementGroup(tx transaction, c PopulationCatalog, revision Digest, previous uuid.UUID, account, provisioner Digest) (CertificateGroup, error) {
	prior, err := s.reservation(tx, previous)
	if err != nil {
		return CertificateGroup{}, err
	}
	r := prior.Request
	if r.Protocol != ACME || r.Provisioner != provisioner || r.Account != account {
		return CertificateGroup{}, ErrNoOrderBinding
	}
	if !present(revision) {
		return c.group(DefaultGroupID(c.Authority))
	}
	member, err := s.memberAt(tx, previous, revision)
	if err != nil {
		return CertificateGroup{}, err
	}
	return c.group(member.Current)
}

// ClassifyACME derives the operation for a verified order proof. The ACME
// adapter supplies the authenticated account, assignment, exact final profile
// and proven identity relation. Initial and Current must come from the trusted
// policy snapshots. The predecessor is the actual certificate DER, never a
// client-selected generation. A success is only a proposal for Reserve and
// Guard.Describe. Guard.Commit repeats the checks under exclusion.
func (s *Store) ClassifyACME(a Authorization, der []byte, link decision.Link, now time.Time) (Authorization, error) {
	r := &a.Original
	f := &a.Facts
	if s == nil || r.Protocol != ACME || f.Scope.Protocol != decision.ACME || f.Intent != "" ||
		f.Previous != nil || r.Previous != uuid.Nil || r.Operation != "" || now.IsZero() ||
		!r.Assignment.Valid() || r.Assignment.Authority != s.AuthorityID() || r.Assignment.Epoch != s.Epoch() ||
		r.Assignment.Path != r.Path || r.Path.Generation != f.Scope.Generation ||
		r.Account != sha256.Sum256([]byte(f.Account)) || r.Provisioner != sha256.Sum256([]byte(f.Scope.Provisioner)) {
		return Authorization{}, ErrInvalid
	}
	alg, err := subjectAlgorithm(r.SPKI)
	if err != nil || alg != f.Scope.Subject.Algorithm {
		return Authorization{}, ErrInvalid
	}
	if len(der) == 0 {
		if link != 0 {
			return Authorization{}, ErrInvalid
		}
	} else {
		previous, err := s.ByLeaf(der)
		if err != nil {
			return Authorization{}, err
		}
		if previous.Request.Protocol != ACME || previous.Request.Provisioner != r.Provisioner ||
			previous.Request.Account != r.Account || previous.Request.Order == r.Order {
			return Authorization{}, ErrConflict
		}
		f.Previous, err = s.acmePredecessor(previous, der, link, *f, r.SPKI)
		if err != nil {
			return Authorization{}, err
		}
		r.Previous = previous.ID
	}
	f.Now = now
	result := decision.EvaluateBoth(*f, a.Initial, a.Current)
	if !result.Allowed() {
		return Authorization{}, ErrConflict
	}
	r.Operation = Operation(result.Operation)
	if !r.valid() {
		return Authorization{}, ErrInvalid
	}
	return a, nil
}

func (s *Store) acmePredecessor(previous Reservation, der []byte, link decision.Link,
	f decision.Request, target []byte,
) (*decision.Predecessor, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrStore
	}
	profile, err := certificateProfile(cert)
	if err != nil {
		return nil, err
	}
	old, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	key, err := identity.ParseSPKI(target)
	if err != nil {
		return nil, err
	}
	relation, err := decision.CompareSubjectKeys(old, key)
	if err != nil {
		return nil, err
	}
	material, err := s.KeyStatus(old)
	if err != nil {
		return nil, err
	}
	state := decision.Clear
	if material.Blocked {
		state = decision.Blocked
	}
	status := decision.Current
	if _, err := s.Revocation(previous.ID); err == nil {
		status = decision.Revoked
	} else if !errors.Is(err, ErrMissing) {
		return nil, err
	}
	return &decision.Predecessor{
		Link:        link,
		Provisioner: f.Scope.Provisioner,
		Account:     f.Account,
		Generation:  previous.Request.Path.Generation,
		Subject:     profile,
		Relation:    relation,
		Key:         state,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		Status:      status,
	}, nil
}
