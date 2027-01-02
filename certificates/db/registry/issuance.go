// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Protocol scopes the stable operation identifier. Identifiers and proof
// references are digests of canonical public facts, never tokens or keys.
type Protocol string

const (
	Native Protocol = "native"
	ACME   Protocol = "acme"
	RA     Protocol = "ra"
)

type Operation string

const (
	Issue Operation = "issue"
	Renew Operation = "renew"
	Rekey Operation = "rekey"
)

// Request binds all authenticated facts before a possible signing effect.
// RequestHash covers the exact authorized request, including identifiers.
// TBSHash binds the bytes the signer must sign. Account and Order are
// mandatory together for ACME. A replacement can use Issue with a link.
// Serial is a canonical positive decimal X.509 serial, up to 20 DER octets.
// Non-ACME predecessors require the same principal. ACME uses the stable
// account binding across account key changes.
// Publication identifies the predetermined publication scope and endpoints.
type Request struct {
	// Managed operations carry their original assignment independently
	// of the revision used for the final commitment. CSRHash is SHA-256
	// of the exact request DER when that proof is used.
	Assignment          Assignment `json:",omitzero"`
	CSRHash             Digest     `json:",omitzero"`
	Protocol            Protocol
	Operation           Operation
	Intent              Digest
	Principal           Digest
	Provisioner         Digest
	Account             Digest
	Order               Digest
	RequestHash         Digest
	TBSHash             Digest
	Profile             Digest
	Proof               Digest
	Publication         Digest
	Revision            uint64
	Previous            uuid.UUID
	Path                Path
	Serial              string
	SPKI                []byte
	PopulationNotBefore time.Time `json:",omitzero"`
	PopulationNotAfter  time.Time `json:",omitzero"`
}

// Reservation always refers to a consumed serial, even when no answer
// was recorded. Absence of a completed result never proves non-issuance.
type Reservation struct {
	ID         uuid.UUID
	Request    Request
	Historical bool
}

// Result holds the exact public leaf and a reference to its immutable path.
type Result struct {
	ID          uuid.UUID
	Leaf        []byte
	Fingerprint Digest
}

func validSerial(serial string) bool {
	if len(serial) == 0 || len(serial) > 48 || serial[0] == '0' {
		return false
	}
	n, ok := new(big.Int).SetString(serial, 10)
	return ok && n.Sign() > 0 && n.BitLen() <= 159 && n.String() == serial
}

func (r Request) valid() bool {
	if !validSerial(r.Serial) || !validCounter(r.Revision) || !validID(r.Path.Generation) || !present(r.Path.Chain) || !present(r.Path.Version) {
		return false
	}
	for _, d := range []Digest{r.Intent, r.Principal, r.Provisioner, r.RequestHash, r.TBSHash, r.Profile, r.Proof, r.Publication} {
		if !present(d) {
			return false
		}
	}
	switch r.Protocol {
	case Native, RA:
		if present(r.Account) || present(r.Order) {
			return false
		}
	case ACME:
		if !present(r.Account) || !present(r.Order) {
			return false
		}
	default:
		return false
	}
	switch r.Operation {
	case Issue:
	case Renew, Rekey:
		if !validID(r.Previous) {
			return false
		}
	default:
		return false
	}
	return len(r.SPKI) > 0 && len(r.SPKI) <= 4096
}

type serialBinding struct {
	First      uuid.UUID
	Historical bool
	Ambiguous  bool
}

func (s *Store) reserve(tx transaction, v Reservation, subject identity.PublicKey) error {
	r := v.Request
	idx := s.config.index
	chain, err := s.chain(tx, r.Path)
	if err != nil {
		return err
	}
	if !v.Historical {
		if err := s.checkImportedRole(tx, r.Path.Generation); err != nil {
			return err
		}
		head, current, err := s.active(tx)
		if err != nil {
			return err
		}
		if head.Number != r.Revision {
			return ErrConflict
		}
		if err := s.checkAssignment(tx, head, current, r); err != nil {
			return err
		}
	}
	if err := s.checkDNAuthority(tx, r.Path.Generation); err != nil {
		return err
	}
	if err := s.checkPublication(tx, r, v.Historical); err != nil {
		return err
	}
	if err := s.checkRecordedRevocation(tx, r.Path); err != nil && !v.Historical {
		return err
	}
	if err := s.guardReservation(tx, v, subject, chain); err != nil {
		return err
	}
	gen, err := read[generation](tx, idx("generation", r.Path.Generation[:]))
	if err != nil || len(gen.Name) == 0 {
		return ErrStore
	}
	if validID(r.Previous) {
		prior, err := s.reservation(tx, r.Previous)
		if err != nil {
			return err
		}
		if _, err := s.result(tx, prior.ID); err != nil {
			return err
		}
		prev := prior.Request
		if r.Protocol != prev.Protocol || prev.Provisioner != r.Provisioner || prev.Account != r.Account ||
			(r.Protocol != ACME && prev.Principal != r.Principal) {
			return ErrConflict
		}
		if r.Operation != Issue && (prev.Path.Generation != r.Path.Generation || r.Profile != prev.Profile) {
			if v.Historical || r.Protocol != Native || !validID(r.Assignment.Group) {
				return ErrConflict
			}
			if err := s.checkMigration(tx, r, prior); err != nil {
				return err
			}
		}
		original, err := identity.ParseSPKI(prev.SPKI)
		if err != nil {
			return ErrStore
		}
		if !v.Historical && r.Protocol == Native && (r.Operation == Renew || r.Operation == Rekey) {
			if err := s.checkEffectRevocation(tx, v); err != nil {
				return err
			}
			if err := s.checkHolder(tx, original); err != nil {
				return err
			}
		}
		shared, err := original.SharesMaterial(subject)
		if err != nil || r.Operation == Renew && !original.Equal(subject) || r.Operation == Rekey && shared {
			return ErrConflict
		}
	}
	k := idx("intent", []byte(r.Protocol), r.Intent[:])
	if r.Protocol == RA {
		if err := requireAbsent(tx, idx("ra-closed", r.Intent[:])); err != nil {
			return err
		}
	}
	if id, err := read[uuid.UUID](tx, k); err == nil {
		prior, err := s.reservation(tx, id)
		if err != nil || prior.Request.Intent != r.Intent || prior.Request.Protocol != r.Protocol {
			return ErrStore
		}
		if prior.Request.Principal != r.Principal {
			return ErrMissing
		}
		return ErrConflict
	} else if err != ErrMissing {
		return err
	}
	if err := write(tx, k, v.ID); err != nil {
		return err
	}
	for _, part := range append(subject.Components(), subject) {
		hash := part.Digest()
		if err := requireAbsent(tx, idx("ca-material", hash[:])); err != nil {
			return err
		}
	}
	if r.Protocol == ACME {
		if err := insert(tx, idx("order", r.Account[:], r.Order[:]), v.ID); err != nil {
			return err
		}
	}
	dn := sha256.Sum256(gen.Name)
	// The activated successor also signed its isolated rehearsal leaf.
	// That serial cannot later identify a different certificate.
	if err := requireAbsent(tx, idx("issuer-trial-serial", dn[:], []byte(r.Serial))); err != nil {
		return err
	}
	if err := insert(tx, idx("issuer-serial", dn[:], []byte(r.Serial)), v.ID); err != nil {
		return err
	}
	if err := insert(tx, idx("qualified", r.Path.Generation[:], []byte(r.Serial)), v.ID); err != nil {
		return err
	}
	serialKey := idx("serial", []byte(r.Serial))
	old, err := read[serialBinding](tx, serialKey)
	switch err {
	case ErrMissing:
		old = serialBinding{First: v.ID, Historical: v.Historical}
	case nil:
		if !v.Historical || !old.Historical || !validID(old.First) {
			return ErrConflict
		}
		old.Ambiguous = true
	default:
		return err
	}
	if err := write(tx, serialKey, old); err != nil {
		return err
	}
	if err := insert(tx, idx("reservation", v.ID[:]), v); err != nil {
		return err
	}
	if err := s.trackObligation(tx, v); err != nil {
		return err
	}
	return s.indexRequest(tx, v, subject)
}

// Reserve is a create-only transaction. Only a successful first reservation
// may advance toward a signing decision. Callers reconcile errors by intent,
// never by retrying a signing effect. An intent owned by another principal
// yields ErrMissing. Remote callers must mask all storage failures and must
// authorize access before passing a request into this local interface.
func (s *Store) Reserve(r Request) (uuid.UUID, error) {
	if !r.valid() || s.importing {
		return uuid.Nil, ErrInvalid
	}
	key, err := identity.ParseSPKI(r.SPKI)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return uuid.Nil, ErrStore
	}
	v := Reservation{ID: id, Request: r}
	if err = s.decision(context.Background(), func(tx transaction) error { return s.reserve(tx, v, key) }); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func (s *Store) reservation(tx transaction, id uuid.UUID) (Reservation, error) {
	v, err := read[Reservation](tx, s.config.index("reservation", id[:]))
	if err != nil {
		return Reservation{}, err
	}
	if v.ID != id || !validID(id) || !v.Request.valid() {
		return Reservation{}, ErrStore
	}
	return v, nil
}

// ByIntent is scoped to the original principal. Further protocol-specific
// authorization belongs to the authenticated caller of this local store.
func (s *Store) ByIntent(p Protocol, intent, principal Digest) (Reservation, error) {
	var v Reservation
	if !present(intent) || !present(principal) || (p != ACME && p != Native && p != RA) {
		return v, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		id, err := read[uuid.UUID](tx, s.config.index("intent", []byte(p), intent[:]))
		if err != nil {
			return err
		}
		v, err = s.reservation(tx, id)
		if err != nil || v.Request.Intent != intent || v.Request.Protocol != p {
			return ErrStore
		}
		if principal != v.Request.Principal {
			return ErrMissing
		}
		return nil
	})
	if err != nil {
		return Reservation{}, err
	}
	return v, nil
}

// Resolve requires a generation whenever historical serials collide.
// A reserved but incomplete operation remains distinguishable via Receipt.
func (s *Store) Resolve(serial string, generation uuid.UUID) (Reservation, error) {
	var v Reservation
	if !validSerial(serial) {
		return v, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		entry, err := read[serialBinding](tx, s.config.index("serial", []byte(serial)))
		if err != nil {
			return err
		}
		id := entry.First
		if generation != uuid.Nil {
			id, err = read[uuid.UUID](tx, s.config.index("qualified", generation[:], []byte(serial)))
			if err != nil {
				return err
			}
		} else if entry.Ambiguous {
			return ErrAmbiguous
		}
		v, err = s.reservation(tx, id)
		if err != nil || v.Request.Serial != serial || generation != uuid.Nil && v.Request.Path.Generation != generation {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return Reservation{}, err
	}
	return v, nil
}

func (s *Store) result(tx transaction, id uuid.UUID) (Result, error) {
	v, err := read[Result](tx, s.config.index("receipt", id[:]))
	if err != nil {
		return Result{}, err
	}
	if v.ID != id || !validID(id) || len(v.Leaf) == 0 || len(v.Leaf) > maxDER || sha256.Sum256(v.Leaf) != v.Fingerprint {
		return Result{}, ErrStore
	}
	return v, nil
}

// Receipt returns the original bytes only after a successful commit.
func (s *Store) Receipt(id uuid.UUID) (Result, error) {
	var v Result
	err := s.run(false, func(tx transaction) error {
		var err error
		v, err = s.result(tx, id)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	return v, nil
}

// verifyResult checks exact TBS, profile-bearing SPKI, issuer path, signature
// and serial. The caller must establish authorization, status and possession
// separately. at is the authenticated issuance instant, not the recovery date.
func verifyResult(r Request, chain Chain, der []byte, at time.Time) error {
	if len(der) == 0 || len(der) > maxDER || at.IsZero() || len(chain.DER) == 0 {
		return ErrInvalid
	}
	path := append(slices.Clone(chain.DER), der)
	if composite.CheckTransportChain(path) != nil {
		return ErrInvalid
	}
	// The public-target verifier authenticates an exact path for signing
	// and KEM subjects without requiring a particular TLS purpose. Unlike a
	// revocation lookup, an issuance must be within the leaf validity window.
	cert, err := x509.ParseCertificate(der)
	if err != nil || at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
		return ErrInvalid
	}
	set := make([]*x509.Certificate, 0, len(path)-1)
	for i := len(path) - 1; i > 0; i-- {
		set = append(set, &x509.Certificate{Raw: path[i]})
	}
	if _, err := composite.VerifyRevocationTarget(set, []*x509.Certificate{{Raw: path[0]}}, at); err != nil {
		return ErrInvalid
	}
	if validID(r.Assignment.Group) && (!cert.NotBefore.Equal(r.PopulationNotBefore) || !cert.NotAfter.Equal(r.PopulationNotAfter)) {
		return ErrConflict
	}
	if cert.IsCA || cert.SerialNumber == nil || cert.SerialNumber.String() != r.Serial ||
		!bytes.Equal(cert.RawSubjectPublicKeyInfo, r.SPKI) || sha256.Sum256(cert.RawTBSCertificate) != r.TBSHash {
		return ErrConflict
	}
	return nil
}

func (s *Store) saveReceipt(tx transaction, id uuid.UUID, der []byte) error {
	fingerprint := sha256.Sum256(der)
	if err := insert(tx, s.config.index("issued-der", fingerprint[:]), id); err != nil {
		return err
	}
	if err := insert(tx, s.config.index("receipt", id[:]), Result{ID: id, Leaf: der, Fingerprint: fingerprint}); err != nil {
		return err
	}
	if err := s.bindMember(tx, id, fingerprint); err != nil {
		return err
	}
	return s.fulfillObligation(tx, id, der)
}

// Complete persists the result exactly once. No signing occurs inside a
// transaction. A failed validation does not release the reservation.
func (s *Store) Complete(id uuid.UUID, der []byte, at time.Time) error {
	if !validID(id) || s.importing {
		return ErrInvalid
	}
	var v Reservation
	var chain Chain
	err := s.run(false, func(tx transaction) error {
		var err error
		v, err = s.reservation(tx, id)
		if err != nil {
			return err
		}
		chain, err = s.chain(tx, v.Request.Path)
		return err
	})
	if err != nil {
		return err
	}
	if err = verifyResult(v.Request, chain, der, at); err != nil {
		return err
	}
	return s.run(true, func(tx transaction) error {
		// A guarded site may only persist signed results through its
		// winning commitment or offline evidence reconciliation.
		if requireAbsent(tx, s.config.index("effect-domains")) != nil {
			return ErrConflict
		}
		current, err := s.reservation(tx, id)
		if err != nil || !reflect.DeepEqual(current, v) {
			return ErrStore
		}
		return s.saveReceipt(tx, id, der)
	})
}
