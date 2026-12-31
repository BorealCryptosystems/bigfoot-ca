// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// VerifiedVotes independently verifies every signature on the exact v3
// checkpoint. Only well-formed optional votes can be discounted.
// Version 3 uses the same half-open interval as durable admission:
// signed - skew <= now < signed + age. A vote expiring exactly now
// cannot authorize the transaction that would consume it.
func VerifiedVotes(c Checkpoint, policy certificate.GenericTrust, now time.Time, f Freshness) ([]uint64, error) {
	if !f.valid() || now.Unix() <= 0 || c.Size == 0 || c.Size > maxUint48 || len(c.Signatures) == 0 || len(c.Signatures) > policy.Certificate.Limits.MaxCosignatures || policy.MinimumValid < 1 {
		return nil, ErrEncoding
	}
	origin, e := certificate.LogOrigin(policy.Certificate.CAID, policy.Certificate.LogNumber)
	if e != nil {
		return nil, ErrEncoding
	}
	valid := map[string]bool{}
	var times []uint64
	for i, s := range c.Signatures {
		if len(s.ID) == 0 || len(s.ID) > 255 || s.Timestamp == 0 || len(s.Signature) != mldsa.MLDSA44SignatureSize || i > 0 && !cosignerLess(c.Signatures[i-1].ID, s.ID) {
			return nil, ErrEncoding
		}
		for _, p := range policy.Cosigners {
			if !bytes.Equal(p.ID, s.ID) {
				continue
			}
			name, err := certificate.Name(p.ID)
			if err != nil {
				return nil, ErrEncoding
			}
			if s.Timestamp <= math.MaxInt64 && s.Timestamp <= uint64(now.Add(f.MaxFutureSkew).Unix()) && time.Unix(int64(s.Timestamp), 0).After(now.Add(-f.MaxAge)) && cosign.Verify(p.Public, cosign.Signature{Name: name, Timestamp: s.Timestamp, Bytes: s.Signature}, origin, 0, c.Size, c.Root) == nil {
				valid[string(s.ID)] = true
				times = append(times, s.Timestamp)
			}
			break
		}
	}
	if len(valid) < policy.MinimumValid {
		return nil, ErrEncoding
	}
	for _, p := range policy.Cosigners {
		if p.Required && !valid[string(p.ID)] {
			return nil, ErrEncoding
		}
	}
	return times, nil
}
