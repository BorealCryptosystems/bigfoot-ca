// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/x509"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Enrollment binds a subordinate CA request to a stable local signer.
// SubjectDER and SPKI contain the exact public DER, not PEM or aliases.
type Enrollment struct {
	ContinuityFrom uuid.UUID `json:",omitzero"`
	ID             uuid.UUID
	Generation     uuid.UUID
	KeyRef         Digest
	SubjectDER     []byte
	SPKI           []byte
}

type enrollmentRecord struct {
	Request Enrollment
	CSR     []byte
}

func (e Enrollment) matches(other Enrollment) bool {
	return e.ContinuityFrom == other.ContinuityFrom && e.ID == other.ID && e.Generation == other.Generation && e.KeyRef == other.KeyRef &&
		bytes.Equal(e.SubjectDER, other.SubjectDER) && bytes.Equal(e.SPKI, other.SPKI)
}

func (e Enrollment) verifies(csr []byte) bool {
	spki, err := requestKey(csr)
	if err != nil || !bytes.Equal(spki, e.SPKI) {
		return false
	}
	req, err := x509.ParseCertificateRequest(csr)
	return err == nil && bytes.Equal(req.RawSubject, e.SubjectDER)
}

// InitialCSR returns the exact signed public request associated with the
// initialization attempt. No key, password or current provider is required.
func (s *Store) InitialCSR() ([]byte, error) {
	var raw []byte
	err := s.run(false, func(tx transaction) error {
		var err error
		raw, err = fetchDER(tx, s.config.index("initial-csr", s.config.Site.Attempt[:]), s.config.CSR)
		return err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// EnrollmentCSR reads an existing local enrollment without reserving anything
// or invoking a provider. A completed request returns its exact verified CSR.
// ErrUncertain returns only the public request whose signing result is missing;
// it never authorizes another attempt. ErrMissing means no record was found,
// not proof that an external effect could not have occurred. Returned buffers
// belong to the caller. Access requires local registry ownership.
func (s *Store) EnrollmentCSR(id uuid.UUID) (Enrollment, []byte, error) {
	if !validID(id) {
		return Enrollment{}, nil, ErrInvalid
	}
	var record enrollmentRecord
	err := s.run(false, func(tx transaction) error {
		var err error
		record, err = read[enrollmentRecord](tx, s.config.index("enrollment", id[:]))
		return err
	})
	if err != nil {
		return Enrollment{}, nil, err
	}
	e := record.Request
	if e.ID != id || !validID(e.Generation) || !present(e.KeyRef) || len(e.SubjectDER) > maxDER {
		return Enrollment{}, nil, ErrStore
	}
	if _, err := identity.ParseDN(e.SubjectDER); err != nil {
		return Enrollment{}, nil, ErrStore
	}
	if _, err := identity.ParseSPKI(e.SPKI); err != nil {
		return Enrollment{}, nil, ErrStore
	}
	e.SubjectDER = bytes.Clone(e.SubjectDER)
	e.SPKI = bytes.Clone(e.SPKI)
	if len(record.CSR) == 0 {
		return e, nil, ErrUncertain
	}
	if !e.verifies(record.CSR) {
		return Enrollment{}, nil, ErrStore
	}
	return e, bytes.Clone(record.CSR), nil
}

// EnrollCSR reserves the generation and exact request before calling the
// local signer without a write lock. For a fresh ordinary generation, the
// DN is checked before signing and claimed only when the verified CSR commits.
// After interruption, a new request with a fresh ID, generation and key may
// use that unclaimed DN. A concurrent import or request may commit first,
// in which case the losing CSR is discarded. Reopening a completed request returns
// the original bytes. Use Site.Attempt as ID to bind the initial public CSR
// without a new signature. An unresolved signing attempt is never repeated.
func (s *Store) EnrollCSR(e Enrollment, create func() ([]byte, error)) ([]byte, error) {
	if e.ContinuityFrom != uuid.Nil && e.ID != e.Generation || s.importing || !validID(e.ID) || !validID(e.Generation) || !present(e.KeyRef) || len(e.SubjectDER) > maxDER {
		return nil, ErrInvalid
	}
	dn, err := identity.ParseDN(e.SubjectDER)
	if err != nil {
		return nil, ErrInvalid
	}
	key, err := identity.ParseSPKI(e.SPKI)
	if err != nil {
		return nil, ErrInvalid
	}
	e.SubjectDER = bytes.Clone(e.SubjectDER)
	e.SPKI = bytes.Clone(e.SPKI)
	var initial []byte
	if e.ID == s.config.Site.Attempt {
		initial, err = s.InitialCSR()
		if err != nil || !e.verifies(initial) || e.KeyRef != s.config.Site.KeyPlan {
			return nil, ErrConflict
		}
	}
	idx := s.config.index
	row := idx("enrollment", e.ID[:])
	pending := idx("awaiting-response", e.Generation[:])
	var existing, newName []byte
	err = s.run(true, func(tx transaction) error {
		v, err := read[enrollmentRecord](tx, row)
		if err == nil {
			if !e.matches(v.Request) {
				return ErrConflict
			}
			if len(v.CSR) == 0 {
				return ErrUncertain
			}
			existing = v.CSR
			return nil
		}
		if err != ErrMissing {
			return err
		}
		if create == nil && initial == nil {
			return ErrInvalid
		}
		if err := s.protectCA(tx, key); err != nil {
			return err
		}
		// A later request is possible only after a response has been bound.
		current, err := read[uuid.UUID](tx, pending)
		if err == nil {
			if _, err := read[Path](tx, idx("response", current[:])); err != nil {
				return ErrConflict
			}
		} else if err != ErrMissing {
			return err
		}
		newName, err = s.reserveGeneration(tx, e.Generation, e.KeyRef, e.SPKI, key, dn, e.ContinuityFrom)
		if err != nil {
			return err
		}
		if newName != nil {
			// The initial CSR is already signed. Otherwise check availability
			// now, without leaving a name owner if signing is interrupted.
			if initial != nil {
				err = insert(tx, newName, e.Generation)
			} else {
				err = requireAbsent(tx, newName)
			}
			if err != nil {
				return err
			}
		}
		if err := write(tx, pending, e.ID); err != nil {
			return err
		}
		existing = initial
		return insert(tx, row, enrollmentRecord{Request: e, CSR: initial})
	})
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if !e.verifies(existing) {
			return nil, ErrStore
		}
		return existing, nil
	}
	der, err := create()
	if err != nil || !e.verifies(der) {
		return nil, ErrUncertain
	}
	der = bytes.Clone(der)
	err = s.run(true, func(tx transaction) error {
		v, err := read[enrollmentRecord](tx, row)
		if err != nil || !e.matches(v.Request) || len(v.CSR) != 0 {
			return ErrStore
		}
		current, err := read[uuid.UUID](tx, pending)
		if err != nil || current != e.ID {
			return ErrStore
		}
		// A competing request or import may have committed while the
		// signer was running. Never overwrite its name or return a losing CSR.
		if newName != nil {
			if err := insert(tx, newName, e.Generation); err != nil {
				return err
			}
		}
		v.CSR = der
		return write(tx, row, v)
	})
	if err != nil {
		return nil, err
	}
	return der, nil
}

// The first verified response fixes the exact certificate. Recertification
// through this flow requires a fresh enrollment. A different ancestor may
// still provide a new authenticated path for the same certificate.
func (s *Store) bindResponse(tx transaction, path Path) error {
	idx := s.config.index
	id, err := read[uuid.UUID](tx, idx("awaiting-response", path.Generation[:]))
	if err == ErrMissing {
		return nil
	}
	if err != nil {
		return err
	}
	v, err := read[enrollmentRecord](tx, idx("enrollment", id[:]))
	if err != nil || v.Request.ID != id || v.Request.Generation != path.Generation || len(v.CSR) == 0 {
		return ErrConflict
	}
	row := idx("response", id[:])
	prev, err := read[Path](tx, row)
	if err == ErrMissing {
		return insert(tx, row, path)
	}
	if err != nil {
		return err
	}
	if prev.Generation != path.Generation || prev.Version != path.Version {
		return ErrConflict
	}
	return nil
}
