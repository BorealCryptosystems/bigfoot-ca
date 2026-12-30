// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

// retainEvidence is deliberately separate from an operational transaction.
// A superseded incarnation may append exactly one verified signed artifact
// under its immutable prior commitment. It cannot change an effect, head,
// pending slot, published watermark or delivery state. Only the two private
// commitment verifiers below can supply an evidence key. There is no public
// import or recovery entry point; reconciliation remains a distinct authority.
func (s *Store) retainEvidence(verify func(transaction) ([]byte, []byte, error)) error {
	return retryDecision(context.Background(), func() error {
		s.writer.Lock()
		defer s.writer.Unlock()
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.closed || s.importing || s.db.close == nil {
			return ErrClosed
		}
		var inner error
		err := s.db.update(func(tx transaction) error {
			if inner = checkMode(tx, s.config, false); inner != nil {
				return inner
			}
			var key, der []byte
			key, der, inner = verify(tx)
			if inner == nil {
				inner = immutableBytes(tx, key, der)
			}
			return inner
		})
		if errors.Is(err, database.ErrTransactionAborted) {
			return database.ErrTransactionAborted
		}
		if inner != nil {
			return inner
		}
		if err != nil {
			return ErrUncertain
		}
		return nil
	})
}

func (f Footprint) retainLateResult(der []byte) error {
	if f.owner == nil || !f.owner.shared || !f.owner.registered(f.store) || len(der) == 0 || len(der) > maxDER {
		return ErrInvalid
	}
	der = bytes.Clone(der)
	s := f.store
	return s.retainEvidence(func(tx transaction) ([]byte, []byte, error) {
		reserved, err := s.reservation(tx, f.plan.ID)
		if err != nil || !reflect.DeepEqual(reserved, f.reserved) {
			return nil, nil, ErrConflict
		}
		effect, err := s.effect(tx, reserved)
		if err != nil || !effect.Dispatched || effect.Commitment != publicHash(f.plan) ||
			(effect.State != EffectUncertain && effect.State != EffectIssued) {
			return nil, nil, ErrConflict
		}
		if effect.State == EffectIssued && effect.Fingerprint != sha256.Sum256(der) {
			return nil, nil, ErrConflict
		}
		if err := verifyResult(reserved.Request, f.chain, der, effect.At); err != nil {
			return nil, nil, err
		}
		return s.config.index("effect-late-result", f.plan.ID[:]), der, nil
	})
}

func (p publicationPlan) retainLateCRL(der []byte) error {
	if p.owner == nil || !p.owner.shared || !p.owner.registered(p.store) || len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes {
		return ErrInvalid
	}
	der = bytes.Clone(der)
	s, r := p.store, p.auth.Reservation
	return s.retainEvidence(func(tx transaction) ([]byte, []byte, error) {
		reserved, err := read[CRLReservation](tx, s.config.index("crl-reservation", r.Scope[:], []byte(r.Number)))
		if err != nil || reserved != r {
			return nil, nil, ErrConflict
		}
		authorized, err := read[Digest](tx, s.config.index("crl-authorization", r.Scope[:], []byte(r.Number)))
		if err != nil || authorized != p.hash {
			return nil, nil, ErrConflict
		}
		binding, err := read[crlReplicaOwner](tx, s.config.index("crl-replica", r.Scope[:], []byte(r.Number)))
		owner := p.owner.replicas[s]
		if err != nil || binding.Reservation != r || owner == nil ||
			binding.Replica.ID != owner.id || binding.Replica.Incarnation != owner.incarnation {
			return nil, nil, ErrConflict
		}
		chain, err := s.chain(tx, r.Owner)
		if err != nil || len(chain.DER) == 0 {
			return nil, nil, ErrStore
		}
		list, err := composite.VerifyIssuerCRL(chain.DER[len(chain.DER)-1], der, p.scope.IDP, p.start)
		if err != nil || list.Number == nil || list.Number.String() != r.Number ||
			sha256.Sum256(list.RawTBSRevocationList) != r.TBSHash || uint64(len(list.RevokedCertificateEntries)) != r.Sequence {
			return nil, nil, ErrInvalid
		}
		return s.config.index("crl-late-result", r.Scope[:], []byte(r.Number)), der, nil
	})
}
