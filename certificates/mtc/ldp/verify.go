// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Freshness defines explicit limits for each independently timed signature.
type Freshness struct {
	MaxAge        time.Duration
	MaxFutureSkew time.Duration
}

func (limits Freshness) valid() bool {
	return limits.MaxAge > 0 && limits.MaxFutureSkew >= 0
}

func verifyCheckpoint(value Checkpoint, policy certificate.GenericTrust,
	now time.Time, freshness Freshness,
) error {
	if !freshness.valid() || now.Unix() <= 0 || value.Size == 0 ||
		value.Size > maxUint48 || len(value.Signatures) == 0 ||
		len(value.Signatures) > policy.Certificate.Limits.MaxCosignatures {
		return ErrEncoding
	}
	origin, err := certificate.LogOrigin(policy.Certificate.CAID,
		policy.Certificate.LogNumber)
	if err != nil {
		return ErrEncoding
	}
	verified := make(map[string]bool, len(policy.Cosigners))
	for _, signature := range value.Signatures {
		var approved *certificate.PolicyCosigner
		for index := range policy.Cosigners {
			if bytes.Equal(signature.ID, policy.Cosigners[index].ID) {
				approved = &policy.Cosigners[index]
				break
			}
		}
		if approved == nil {
			continue
		}
		if verified[string(signature.ID)] || signature.Timestamp == 0 ||
			signature.Timestamp > math.MaxInt64 ||
			signature.Timestamp > uint64(now.Add(freshness.MaxFutureSkew).Unix()) ||
			now.Sub(time.Unix(int64(signature.Timestamp), 0)) > freshness.MaxAge {
			return ErrEncoding
		}
		name, err := certificate.Name(approved.ID)
		if err != nil || cosign.Verify(approved.Public,
			cosign.Signature{
				Name: name, Timestamp: signature.Timestamp,
				Bytes: signature.Signature,
			}, origin, 0, value.Size, value.Root) != nil {
			return ErrEncoding
		}
		verified[string(signature.ID)] = true
	}
	if len(verified) < policy.MinimumValid {
		return ErrEncoding
	}
	for _, signer := range policy.Cosigners {
		if signer.Required && !verified[string(signer.ID)] {
			return ErrEncoding
		}
	}
	return nil
}

// Landmark identifies the earliest active landmark claimed by the C2SP list.
// The list supplies numbering and expiry; the certificate subtree gains its
// cryptographic authority from the signed checkpoint and consistency proofs.
type Landmark struct {
	Number    uint64
	ExpiresAt time.Time
	Interval  merkle.Interval
}

func activeLandmark(items []ledger.Landmark, now time.Time,
	source certificate.GenericSource,
) (Landmark, error) {
	for index := len(items) - 2; index >= 0; index-- {
		current := items[index]
		previous := items[index+1]
		if current.Size <= source.Index || current.Expires < now.Unix() {
			continue
		}
		if source.Index < previous.Size ||
			current.Expires < source.Leaf.NotAfter.Unix() {
			return Landmark{}, ErrEncoding
		}
		left, right, err := merkle.Cover(previous.Size,
			current.Size)
		if err != nil || source.Interval != left &&
			source.Interval != right {
			return Landmark{}, ErrEncoding
		}
		return Landmark{
			Number:    current.Number,
			ExpiresAt: time.Unix(current.Expires, 0).UTC(),
			Interval:  source.Interval,
		}, nil
	}
	return Landmark{}, ErrEncoding
}

// AuthenticateResponse verifies the marked amendment against the caller's
// independently pinned cosigner policy and a previously checked certificate
// source. It never promotes a server-provided key or URL to a trust anchor.
func AuthenticateResponse(response Response,
	source certificate.GenericSource, policy certificate.GenericTrust,
	now time.Time, freshness Freshness, maxLandmarkBytes,
	maxActiveLandmarks int,
) (Landmark, error) {
	if source.Leaf == nil || len(source.Leaf.Raw) == 0 ||
		source.LogNumber != policy.Certificate.LogNumber ||
		now.IsZero() || !now.Before(policy.ExpiresAt) ||
		maxLandmarkBytes <= 0 ||
		maxActiveLandmarks <= 0 {
		return Landmark{}, ErrEncoding
	}
	policy.Certificate.Now = now
	checked, err := certificate.ParseGenericSource(source.Leaf.Raw, policy)
	if err != nil || checked.LogNumber != source.LogNumber ||
		checked.Index != source.Index || checked.Interval != source.Interval ||
		checked.Root != source.Root {
		return Landmark{}, ErrEncoding
	}
	if err := VerifyChain(response, checked.Interval, checked.Root); err != nil {
		return Landmark{}, err
	}
	if err := verifyCheckpoint(response.Checkpoint, policy,
		now, freshness); err != nil {
		return Landmark{}, err
	}
	_, items, err := ledger.ParseActiveLandmarks(response.Landmarks,
		now, maxLandmarkBytes, maxActiveLandmarks)
	if err != nil {
		return Landmark{}, ErrEncoding
	}
	for _, item := range items {
		if item.Size > response.Checkpoint.Size {
			return Landmark{}, ErrEncoding
		}
	}
	return activeLandmark(items, now, checked)
}
