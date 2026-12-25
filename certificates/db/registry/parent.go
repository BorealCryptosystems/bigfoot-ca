// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"math"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ParentEvidence describes the last direct signed CRL for a subordinate.
// MaxAgeSeconds zero records evidence without imposing online freshness.
// An expired observation is never presented as a fresh status.
type ParentEvidence struct {
	Version       Digest
	ParentKey     Digest
	Serial        string
	Number        string
	Fingerprint   Digest
	Size          int
	ThisUpdate    time.Time
	NextUpdate    time.Time
	Checked       time.Time
	MaxAgeSeconds uint64
	Revoked       bool
}

// Fresh reports freshness at the requested instant, with exclusive bounds.
func (p ParentEvidence) Fresh(at time.Time) bool {
	if at.Before(p.ThisUpdate) || !at.Before(p.NextUpdate) {
		return false
	}
	return p.MaxAgeSeconds == 0 || (p.MaxAgeSeconds <= math.MaxInt64/uint64(time.Second) &&
		at.Before(p.ThisUpdate.Add(time.Duration(p.MaxAgeSeconds)*time.Second)))
}

func parentIdentity(chain Chain) (Digest, string, error) {
	if len(chain.DER) < 2 {
		return Digest{}, "", ErrInvalid
	}
	parent, err := x509.ParseCertificate(chain.DER[len(chain.DER)-2])
	if err != nil {
		return Digest{}, "", ErrStore
	}
	sub, err := x509.ParseCertificate(chain.DER[len(chain.DER)-1])
	if err != nil || sub.SerialNumber == nil || !validSerial(sub.SerialNumber.String()) {
		return Digest{}, "", ErrStore
	}
	return sha256.Sum256(parent.RawSubjectPublicKeyInfo), sub.SerialNumber.String(), nil
}

func (p ParentEvidence) compatible(previous ParentEvidence) error {
	if previous.Version != p.Version || previous.ParentKey != p.ParentKey || previous.Serial != p.Serial ||
		previous.MaxAgeSeconds != p.MaxAgeSeconds || previous.Revoked && !p.Revoked ||
		p.ThisUpdate.Before(previous.ThisUpdate) || p.Checked.Before(previous.Checked) {
		return ErrConflict
	}
	n, ok := new(big.Int).SetString(previous.Number, 10)
	if !ok {
		return ErrStore
	}
	m, ok := new(big.Int).SetString(p.Number, 10)
	if !ok {
		return ErrStore
	}
	if m.Cmp(n) < 0 || m.Cmp(n) == 0 && previous.Fingerprint != p.Fingerprint {
		return ErrConflict
	}
	return nil
}

// RecordParent verifies offline evidence under the pinned parent, retaining
// the signed bytes and monotone observation atomically. A valid revocation
// is recorded successfully and prohibits use of this certificate thereafter.
// A change to a version's freshness policy cannot be smuggled in by refresh.
func (s *Store) RecordParent(path Path, der []byte, at time.Time, maxAgeSeconds uint64) error {
	if maxAgeSeconds > math.MaxInt64/uint64(time.Second) || at.IsZero() || len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes {
		return ErrInvalid
	}
	chain, err := s.LoadPath(path)
	if err != nil {
		return err
	}
	parent, serial, err := parentIdentity(chain)
	if err != nil {
		return err
	}
	status, err := composite.IssuerParentStatus(chain.DER[0], chain.DER[1:], der, pathOptions(at))
	if err != nil {
		return ErrInvalid
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.Number == nil || list.Number.Sign() < 0 || list.Number.BitLen() > 159 || !list.ThisUpdate.Before(list.NextUpdate) || !at.Before(list.NextUpdate) {
		return ErrInvalid
	}
	record := ParentEvidence{
		Version: path.Version, ParentKey: parent, Serial: serial,
		Number: list.Number.String(), Fingerprint: sha256.Sum256(der), Size: len(der),
		ThisUpdate: list.ThisUpdate.UTC(), NextUpdate: list.NextUpdate.UTC(), Checked: at.UTC(),
		MaxAgeSeconds: maxAgeSeconds, Revoked: status == composite.RevocationRevoked,
	}
	if !record.Revoked && !record.Fresh(at) {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		k := s.config.index("parent-status", path.Version[:])
		prev, err := read[ParentEvidence](tx, k)
		if err == nil {
			if err := record.compatible(prev); err != nil {
				return err
			}
		} else if err != ErrMissing {
			return err
		}
		if err := s.saveList(tx, der); err != nil {
			return err
		}
		return write(tx, k, record)
	})
}

// ParentStatus returns the signed observation for inspection, including
// stale or revoked evidence. It does not grant permission to use a signer.
func (s *Store) ParentStatus(path Path) (ParentEvidence, []byte, error) {
	var evidence ParentEvidence
	var raw []byte
	err := s.run(false, func(tx transaction) error {
		chain, err := s.chain(tx, path)
		if err != nil {
			return err
		}
		parent, serial, err := parentIdentity(chain)
		if err != nil {
			return err
		}
		evidence, err = read[ParentEvidence](tx, s.config.index("parent-status", path.Version[:]))
		if err != nil {
			return err
		}
		if evidence.Version != path.Version || evidence.ParentKey != parent || evidence.Serial != serial || evidence.Size < 1 || evidence.Size > composite.MaxCompositeCRLDERBytes {
			return ErrStore
		}
		raw, err = s.loadList(tx, evidence.Fingerprint)
		if err != nil || len(raw) != evidence.Size {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return ParentEvidence{}, nil, err
	}
	return evidence, raw, nil
}

// CheckParent returns false with no error only for a stale mandatory
// status. Such a signer is limited to revocation and publication. All
// errors exclude the signer from use. Trust anchors have no parent.
func (s *Store) CheckParent(path Path, at time.Time) (bool, error) {
	if at.IsZero() {
		return false, ErrInvalid
	}
	chain, err := s.LoadPath(path)
	if err != nil {
		return false, err
	}
	if _, err := composite.VerifyMixedIssuerChain(chain.DER[0], chain.DER[1:], pathOptions(at)); err != nil {
		return false, ErrInvalid
	}
	if len(chain.DER) == 1 {
		return true, nil
	}
	p, der, err := s.ParentStatus(path)
	if err != nil {
		return false, err
	}
	if p.Revoked || at.Before(p.Checked) || !p.Checked.Before(p.NextUpdate) || p.MaxAgeSeconds > math.MaxInt64/uint64(time.Second) {
		return false, ErrConflict
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || !bytes.Equal(list.Raw, der) || list.Number == nil || list.Number.String() != p.Number || !list.ThisUpdate.Equal(p.ThisUpdate) || !list.NextUpdate.Equal(p.NextUpdate) {
		return false, ErrStore
	}
	status, err := composite.IssuerParentStatus(chain.DER[0], chain.DER[1:], der, pathOptions(p.Checked))
	if err != nil || status != composite.RevocationGood {
		return false, ErrStore
	}
	return p.MaxAgeSeconds == 0 || p.Fresh(at), nil
}

// An archived path need not be active. Never grant trust based on an absent
// observation here. Activation requires a positive CheckParent result.
func (s *Store) checkRecordedRevocation(tx transaction, path Path) error {
	p, err := read[ParentEvidence](tx, s.config.index("parent-status", path.Version[:]))
	if err == ErrMissing {
		return nil
	}
	if err != nil || p.Version != path.Version {
		return ErrStore
	}
	if p.Revoked {
		return ErrConflict
	}
	return nil
}
