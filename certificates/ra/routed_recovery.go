// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
)

// Called only by the producer after its own dispatch returned an error.
// A concurrent reader never repairs an operation.
func (s *Service) settleAfterError(id string) error {
	rec, err := s.read(id)
	if err != nil || rec.Routed == nil || s.verifyEvidence(rec) != nil {
		return errUnavailable
	}
	if rec.Phase == engaged {
		if err = s.settleRoute(rec); err != nil {
			return errUnavailable
		}
		rec, err = s.read(id)
		if err != nil || s.verifyEvidence(rec) != nil {
			return errUnavailable
		}
	}
	switch rec.Receipt.State {
	case "REJECTED":
		return errDenied
	case "ISSUED", "REVOKED":
		return nil
	default:
		return errUnavailable
	}
}

func (s *Service) settleRoute(rec record) error {
	if rec.Routed == nil || rec.Receipt.State != "PENDING" {
		return errUnavailable
	}
	if rec.Routed.Revocation != nil {
		return s.settleRevocation(rec)
	}
	// The first journal CAS never granted a signing right. On restart
	// reject it only by comparison with that exact witnessed reservation.
	if rec.Phase == reserved {
		return s.reject(rec)
	}
	if rec.Phase != engaged {
		return errUnavailable
	}
	state, err := s.auth.SettleRAIssue(rec.Routed.Binding, rec.Reservation)
	if err != nil {
		return err
	}
	switch state {
	case registry.EffectRejected:
		return s.rejectUnsigned(rec)
	case registry.EffectUncertain, registry.EffectIsolated:
		return nil
	case registry.EffectIssued:
		result, err := s.auth.ReadRAResult(context.Background(), rec.Routed.Binding, true)
		if errors.Is(err, registry.ErrUncertain) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.publish(rec, result.Chain, result.Metadata, result.SPKI)
	default:
		return errUnavailable
	}
}

func (s *Service) settleRevocation(rec record) error {
	v := rec.Routed.Revocation
	outcome, err := s.auth.SettleRARevocation(v.input(rec))
	if err != nil {
		return err
	}
	switch outcome {
	case authority.RARevocationApplied:
		return s.finishRevocation(rec)
	case authority.RARevocationClosed, authority.RARevocationOther:
	default:
		return errUnavailable
	}
	done := rec
	done.Phase = complete
	r := &done.Receipt
	r.State = "REJECTED"
	r.Revision++
	r.Rejection = string(outcome)
	r.At = nowUTC()
	r.Leaf = encoding.EncodeToString(v.Leaf[:])
	r.Serial = rec.Reservation
	r.Reason = v.Reason
	return s.move(&rec, done, func(tx *database.Tx) error {
		key := revocationClaim(rec.Reservation)
		tx.Cmp(table, key, []byte(r.ID))
		tx.Del(table, key)
		return nil
	})
}
