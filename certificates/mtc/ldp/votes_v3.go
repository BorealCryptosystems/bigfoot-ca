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
	indices, err := ComparisonVotes(c, policy, now, f)
	if err != nil {
		return nil, err
	}
	return freshVoteTimes(c, policy, now, f, indices)
}

func freshVoteTimes(c Checkpoint, policy certificate.GenericTrust, now time.Time, f Freshness, indices []int) ([]uint64, error) {
	times := make([]uint64, 0, len(indices))
	fresh := make(map[string]bool, len(indices))
	for _, i := range indices {
		s := c.Signatures[i]
		if time.Unix(int64(s.Timestamp), 0).After(now.Add(-f.MaxAge)) {
			times = append(times, s.Timestamp)
			fresh[string(s.ID)] = true
		}
	}
	if !quorum(policy, fresh) {
		return nil, ErrEncoding
	}
	return times, nil
}

func quorum(policy certificate.GenericTrust, valid map[string]bool) bool {
	if len(valid) < policy.MinimumValid {
		return false
	}
	for _, p := range policy.Cosigners {
		if p.Required && !valid[string(p.ID)] {
			return false
		}
	}
	return true
}

// ComparisonVotes returns indices of all distinct authenticated signatures
// on the checkpoint under the installed policy, including expired votes.
// Only contradiction checks may rely on this result. Any use of a checkpoint
// for acceptance requires the fresh quorum verified by VerifiedVotes.
func ComparisonVotes(c Checkpoint, policy certificate.GenericTrust, now time.Time, f Freshness) ([]int, error) {
	if !f.valid() || now.Unix() <= 0 || c.Size == 0 || c.Size > maxUint48 || len(c.Signatures) == 0 || len(c.Signatures) > policy.Certificate.Limits.MaxCosignatures || policy.MinimumValid < 1 {
		return nil, ErrEncoding
	}
	origin, e := certificate.LogOrigin(policy.Certificate.CAID, policy.Certificate.LogNumber)
	if e != nil {
		return nil, ErrEncoding
	}
	valid := map[string]bool{}
	var indices []int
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
			if s.Timestamp <= math.MaxInt64 && s.Timestamp <= uint64(now.Add(f.MaxFutureSkew).Unix()) &&
				cosign.Verify(p.Public, cosign.Signature{Name: name, Timestamp: s.Timestamp, Bytes: s.Signature}, origin, 0, c.Size, c.Root) == nil {
				valid[string(s.ID)] = true
				indices = append(indices, i)
			}
			break
		}
	}
	if !quorum(policy, valid) {
		return nil, ErrEncoding
	}
	return indices, nil
}
