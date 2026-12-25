// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Match a complete list to the immutable prefix in journal order. In
// particular a newly revoked certificate cannot be counted as published
// by an older reservation. No decision is dropped on certificate expiry.
func (s *Store) matchCRL(r CRLReservation, list *x509.RevocationList) error {
	entries := list.RevokedCertificateEntries
	if list.Number == nil || list.Number.String() != r.Number || uint64(len(entries)) != r.Sequence ||
		sha256.Sum256(list.RawTBSRevocationList) != r.TBSHash {
		return ErrConflict
	}
	var previous Digest
	var cursor uint64
	for cursor < r.Sequence {
		page, err := s.CRLDecisions(r.Scope, r.Sequence, cursor, 256)
		if err != nil {
			return err
		}
		for _, d := range page {
			if d.Previous != previous {
				return ErrStore
			}
			entry := entries[cursor]
			if entry.SerialNumber == nil || entry.SerialNumber.String() != d.Serial ||
				!entry.RevocationTime.Equal(d.Request.At) || entry.RevocationTime.After(list.ThisUpdate) ||
				entry.ReasonCode != d.Request.Reason {
				return ErrConflict
			}
			previous, err = d.digest()
			if err != nil {
				return err
			}
			cursor++
		}
	}
	if previous != r.Decisions {
		return ErrStore
	}
	return nil
}

func (s *Store) verifyCRL(p CRLScope, r CRLReservation, der []byte, at time.Time) error {
	chain, err := s.LoadPath(r.Owner)
	if err != nil {
		return err
	}
	issuer := chain.DER[len(chain.DER)-1]
	list, err := composite.VerifyIssuerCRL(issuer, der, p.IDP, at)
	if err != nil || list.ThisUpdate.After(at) || !at.Before(list.NextUpdate) {
		return ErrInvalid
	}
	return s.matchCRL(r, list)
}

func (s *Store) crlPending(tx transaction, r CRLReservation) (CRLStatus, error) {
	h, err := s.crlHead(tx, r.Scope)
	if err != nil {
		return CRLStatus{}, err
	}
	if err = s.crlRevision(tx, r.Revision); err != nil {
		return CRLStatus{}, err
	}
	if s.importing || h.Pending == nil || *h.Pending != r || r.Epoch != s.config.Epoch {
		return CRLStatus{}, ErrConflict
	}
	if err = s.crlKey(tx, r.Owner); err != nil {
		return CRLStatus{}, err
	}
	return h, nil
}

// StoreCRL verifies the signed candidate outside write transactions, then
// atomically binds its exact DER to the winning reservation. The transport
// CRL size limit applies. This is not confirmation of publication.
func (s *Store) StoreCRL(r CRLReservation, der []byte, at time.Time) error {
	if len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes || at.IsZero() || s.importing {
		return ErrInvalid
	}
	h, err := s.CRLStatus(r.Scope)
	if err != nil {
		return err
	}
	if h.Pending == nil || *h.Pending != r || present(h.Staged) {
		return ErrConflict
	}
	der = bytes.Clone(der)
	if err = s.verifyCRL(h.Policy, r, der, at); err != nil {
		return err
	}
	return s.run(true, func(tx transaction) error {
		if err := s.unguardedCRL(tx); err != nil {
			return err
		}
		return s.stageCRL(tx, r, der)
	})
}

func (s *Store) stageCRL(tx transaction, r CRLReservation, der []byte) error {
	current, err := s.crlPending(tx, r)
	if err != nil {
		return err
	}
	if present(current.Staged) {
		return ErrConflict
	}
	if err = s.saveList(tx, der); err != nil {
		return err
	}
	current.Staged = sha256.Sum256(der)
	return s.updateCRL(tx, current)
}

// StagedCRL returns the exact verified candidate to the authorized publisher
// for readback or retransmission. It never signs or advances the watermark.
func (s *Store) StagedCRL(r CRLReservation, at time.Time) ([]byte, error) {
	return s.stagedCRL(r, at, false)
}

func (s *Store) stagedCRL(r CRLReservation, at time.Time, guarded bool) ([]byte, error) {
	var der []byte
	var policy CRLScope
	err := s.run(false, func(tx transaction) error {
		if !guarded {
			if err := s.unguardedCRL(tx); err != nil {
				return err
			}
		}
		h, err := s.crlPending(tx, r)
		if err != nil {
			return err
		}
		if !present(h.Staged) {
			return ErrMissing
		}
		policy = h.Policy
		der, err = s.loadList(tx, h.Staged)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err = s.verifyCRL(policy, r, der, at); err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256(der)
	if err = s.run(false, func(tx transaction) error {
		h, err := s.crlPending(tx, r)
		if err != nil {
			return err
		}
		if h.Staged != fingerprint {
			return ErrConflict
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return der, nil
}

// ConfirmCRL advances the published pointer only after the caller rereads
// matching, fresh DER on every registered URL. This local store performs
// no network requests. Callers authenticate and attribute the observations.
func (s *Store) ConfirmCRL(r CRLReservation, observed map[string][]byte, at time.Time) error {
	der, err := s.StagedCRL(r, at)
	if err != nil {
		return err
	}
	fingerprint := sha256.Sum256(der)
	h, err := s.CRLStatus(r.Scope)
	if err != nil {
		return err
	}
	if err = matchObserved(h.Policy, observed, der); err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return ErrStore
	}
	return s.run(true, func(tx transaction) error {
		if err := s.unguardedCRL(tx); err != nil {
			return err
		}
		return s.confirmCRL(tx, r, fingerprint, list, Digest{})
	})
}

func matchObserved(policy CRLScope, observed map[string][]byte, der []byte) error {
	urls := policy.urls()
	if len(observed) != len(urls) {
		return ErrConflict
	}
	for _, raw := range urls {
		if !bytes.Equal(observed[raw], der) {
			return ErrConflict
		}
	}
	return nil
}

func (s *Store) confirmCRL(tx transaction, r CRLReservation, fingerprint Digest, list *x509.RevocationList, authorization Digest) error {
	h, err := s.crlPending(tx, r)
	if err != nil {
		return err
	}
	if h.Staged != fingerprint || !crlLess(h.Published.Number, r.Number) {
		return ErrConflict
	}
	h.Published = CRLProof{
		Number: r.Number, Fingerprint: fingerprint, Covered: r.Sequence, Owner: r.Owner,
		ThisUpdate: list.ThisUpdate.UTC(), NextUpdate: list.NextUpdate.UTC(),
		Reservation: publicHash(r), Authorization: authorization,
	}
	if err = insert(tx, s.config.index("crl-proof", r.Scope[:], []byte(r.Number)), h.Published); err != nil {
		return err
	}
	h.Staged = Digest{}
	h.Pending = nil
	h.Phase = CRLOpen
	h.Recovery = uuid.Nil
	return s.updateCRL(tx, h)
}

// PublishedCRL returns only a confirmed, current list, including during a
// normal refresh. Suspended scopes and expired evidence are never current.
func (s *Store) PublishedCRL(ref Digest, at time.Time) ([]byte, error) {
	var der []byte
	var h CRLStatus
	var r CRLReservation
	err := s.run(false, func(tx transaction) error {
		var err error
		h, err = s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		pub := h.Published
		if h.Phase != CRLOpen || pub.Number == "" || s.importing {
			return ErrMissing
		}
		if err = s.crlKey(tx, pub.Owner); err != nil {
			return err
		}
		n := []byte(pub.Number)
		proof, err := read[CRLProof](tx, s.config.index("crl-proof", ref[:], n))
		if err != nil || proof != pub {
			return ErrStore
		}
		r, err = read[CRLReservation](tx, s.config.index("crl-reservation", ref[:], n))
		if err != nil || publicHash(r) != pub.Reservation || r.Scope != ref || r.Number != pub.Number || r.Owner != pub.Owner || r.Sequence != pub.Covered {
			return ErrStore
		}
		if present(pub.Authorization) {
			d, err := read[Digest](tx, s.config.index("crl-authorization", ref[:], n))
			if err != nil || d != pub.Authorization {
				return ErrStore
			}
		}
		der, err = s.loadList(tx, pub.Fingerprint)
		if err != nil {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = s.verifyCRL(h.Policy, r, der, at); err != nil {
		return nil, err
	}
	if err = s.run(false, func(tx transaction) error {
		current, err := s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		if current.Phase != CRLOpen || current.Published != h.Published || current.Term != h.Term {
			return ErrConflict
		}
		err = s.crlKey(tx, r.Owner)
		return err
	}); err != nil {
		return nil, err
	}
	return der, nil
}
