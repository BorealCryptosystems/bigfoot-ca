// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// LocalHead is supplied only from the reader's captured trusted state, never
// from a server response. Its root is not transmitted by RequestURLV3.
type LocalHead struct {
	Size uint64
	Root merkle.Hash
}

// LandmarkObservation is distribution metadata. Signatures on the checkpoint
// do not attest this number or expiry. It cannot authorize trust-anchor IDs or
// persistent trust; its expiry can only shorten a live result's validity.
type LandmarkObservation struct {
	Number         uint64
	PreviousSize   uint64
	Size           uint64
	DeclaredExpiry time.Time
}

// AuthenticateResponseV3 authenticates the checkpoint before classifying any
// historical divergence, then checks local continuity and both canonical roots.
// The returned metadata is explicitly an observation, never an attestation.
// This stateless check does not install or advance a trust generation.
func AuthenticateResponseV3(response ResponseV3, source certificate.GenericSource,
	policy certificate.GenericTrust, head *LocalHead, now time.Time, freshness Freshness,
	maxLandmarkBytes, maxActiveLandmarks int,
) (LandmarkObservation, error) {
	policy.Certificate.Now = now
	if source.Leaf == nil || now.IsZero() || policy.Validate() != nil || maxLandmarkBytes <= 0 || maxActiveLandmarks <= 0 {
		return LandmarkObservation{}, ErrEncoding
	}
	checked, err := certificate.ParseGenericSource(source.Leaf.Raw, policy)
	if err != nil || checked.LogNumber != source.LogNumber || checked.Index != source.Index || checked.Interval != source.Interval || checked.Root != source.Root {
		return LandmarkObservation{}, ErrEncoding
	}
	if _, err := VerifiedVotes(response.Checkpoint, policy, now, freshness); err != nil {
		return LandmarkObservation{}, err
	}
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, policy.Certificate.LogNumber)
	if err != nil || response.Snapshot == ([32]byte{}) || response.Snapshot != SnapshotID(origin, response) {
		return LandmarkObservation{}, ErrEncoding
	}
	if err := verifyHeadV3(response, head); err != nil {
		return LandmarkObservation{}, err
	}
	if response.Certificate.Source != checked.Interval || response.Certificate.SourceRoot != checked.Root || !validBranchV3(response.Certificate, response.Checkpoint) {
		return LandmarkObservation{}, ErrEncoding
	}
	_, items, err := ledger.ParseActiveLandmarks(response.Landmarks, now, maxLandmarkBytes, maxActiveLandmarks)
	if err != nil {
		return LandmarkObservation{}, ErrEncoding
	}
	for _, item := range items {
		if item.Size > response.Checkpoint.Size {
			return LandmarkObservation{}, ErrEncoding
		}
	}
	landmark, err := activeLandmark(items, now, checked)
	if err != nil {
		return LandmarkObservation{}, err
	}
	for i := len(items) - 2; i >= 0; i-- {
		if items[i].Number != landmark.Number {
			continue
		}
		left, right, err := merkle.Cover(items[i+1].Size, items[i].Size)
		if err != nil {
			return LandmarkObservation{}, ErrEncoding
		}
		other := left
		if checked.Interval == left {
			other = right
		} else if checked.Interval != right {
			return LandmarkObservation{}, ErrEncoding
		}
		if other.Start == other.End {
			if response.Companion != nil {
				return LandmarkObservation{}, ErrEncoding
			}
		} else if response.Companion == nil || response.Companion.Source != other || !validBranchV3(*response.Companion, response.Checkpoint) {
			return LandmarkObservation{}, ErrEncoding
		}
		return LandmarkObservation{Number: landmark.Number, PreviousSize: items[i+1].Size,
			Size: items[i].Size, DeclaredExpiry: landmark.ExpiresAt}, nil
	}
	return LandmarkObservation{}, ErrEncoding
}

func validBranchV3(proof SubtreeProof, checkpoint Checkpoint) bool {
	return proof.TargetSize == checkpoint.Size && proof.TargetRoot == checkpoint.Root &&
		len(proof.Consistency) <= 96 && merkle.VerifyConsistency(checkpoint.Size,
		proof.Source.Start, proof.Source.End, proof.Consistency, proof.SourceRoot, checkpoint.Root)
}

// Verify only the common window here. The caller may obtain another
// partition for an older cut, then submit it to the durable verifier.
func verifyHeadV3(response ResponseV3, head *LocalHead) error {
	c := response.Checkpoint
	if head != nil && head.Size == c.Size && head.Root != c.Root {
		return ErrCheckpointDivergence
	}
	if response.Window.VerifyTarget(c.Size, c.Root) != nil {
		return ErrContinuityInvalid
	}
	if head == nil {
		return nil
	}
	if head.Size == 0 || head.Size > merkle.MaxTreeSize {
		return ErrEncoding
	}
	if head.Size > c.Size {
		return ErrCheckpointOlder
	}
	if err := response.Window.Verify(head.Size, head.Root, c.Size, c.Root); err != nil {
		if errors.Is(err, merkle.ErrRange) {
			return ErrContinuityMissing
		}
		return ErrContinuityInvalid
	}
	return nil
}
