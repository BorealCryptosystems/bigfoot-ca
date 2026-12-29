// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenericLandmark is an independently approved landmark. PreviousSize and Size
// are log entry counts; ExpiresAt is a Unix timestamp in seconds. Its subtree
// hashes must be authenticated before inclusion in the versioned trust policy.
type GenericLandmark struct {
	Number       uint64
	PreviousSize uint64
	Size         uint64
	ExpiresAt    int64
	Subtrees     []GenericTrustedSubtree
}

// GenericTrustedSubtree is one of the at most two canonical Merkle intervals
// covering a landmark's new entries. Hash is the exact SHA-256 subtree root.
type GenericTrustedSubtree struct {
	Start uint64
	End   uint64
	Hash  []byte
}

// GenericLandmarkSelection identifies the first landmark containing an entry.
// It carries no trust independently of the policy that selected it.
type GenericLandmarkSelection struct {
	Number    uint64
	ExpiresAt time.Time
	Interval  merkle.Interval
	hash      merkle.Hash
}

func (policy GenericTrust) validateLandmarks() error {
	if len(policy.Landmarks) > 256 {
		return ErrLimit
	}
	var previousNumber, previousSize uint64
	var previousExpiry int64
	for i, landmark := range policy.Landmarks {
		if landmark.Number == 0 || landmark.Number <= previousNumber ||
			landmark.PreviousSize >= landmark.Size ||
			landmark.Size <= previousSize || landmark.Size > merkle.MaxTreeSize ||
			landmark.ExpiresAt <= 0 || landmark.ExpiresAt < previousExpiry ||
			len(landmark.Subtrees) == 0 || len(landmark.Subtrees) > 2 {
			return ErrCertificate
		}
		left, right, err := merkle.Cover(landmark.PreviousSize, landmark.Size)
		if err != nil {
			return ErrCertificate
		}
		expected := []merkle.Interval{left}
		if right.Start != right.End {
			expected = append(expected, right)
		}
		if len(landmark.Subtrees) != len(expected) {
			return ErrCertificate
		}
		for j, subtree := range landmark.Subtrees {
			if subtree.Start != expected[j].Start ||
				subtree.End != expected[j].End ||
				len(subtree.Hash) != len(merkle.Hash{}) {
				return ErrCertificate
			}
		}
		if i == 0 {
			if landmark.PreviousSize == 0 && landmark.Number != 1 {
				return ErrCertificate
			}
		} else {
			consecutive := landmark.Number == previousNumber+1
			if consecutive && landmark.PreviousSize != previousSize ||
				!consecutive && landmark.PreviousSize <= previousSize {
				return ErrCertificate
			}
		}
		previousNumber, previousSize = landmark.Number, landmark.Size
		previousExpiry = landmark.ExpiresAt
	}
	return nil
}

// SelectLandmark uses the earliest active landmark whose tree contains index,
// as required by MTC -09. Missing older landmarks do not become guessed trust.
func (policy GenericTrust) SelectLandmark(index uint64) (
	GenericLandmarkSelection, error,
) {
	if err := policy.Validate(); err != nil || index >= merkle.MaxTreeSize {
		return GenericLandmarkSelection{}, ErrCertificate
	}
	for _, landmark := range policy.Landmarks {
		if landmark.Size <= index {
			continue
		}
		if index < landmark.PreviousSize ||
			!policy.Certificate.Now.Before(time.Unix(landmark.ExpiresAt, 0)) {
			return GenericLandmarkSelection{}, ErrCertificate
		}
		for _, subtree := range landmark.Subtrees {
			if subtree.Start <= index && index < subtree.End {
				var hash merkle.Hash
				copy(hash[:], subtree.Hash)
				return GenericLandmarkSelection{
					Number:    landmark.Number,
					ExpiresAt: time.Unix(landmark.ExpiresAt, 0).UTC(),
					Interval:  merkle.Interval{Start: subtree.Start, End: subtree.End},
					hash:      hash,
				}, nil
			}
		}
		return GenericLandmarkSelection{}, ErrCertificate
	}
	return GenericLandmarkSelection{}, ErrCertificate
}

// VerifyLandmarkRelativeWithPolicy checks an ACME relative representation
// against an authenticated subtree and the same X.509 and revocation policy
// used for standalone verification.
func VerifyLandmarkRelativeWithPolicy(der []byte, policy GenericTrust) (
	*x509.Certificate, GenericLandmarkSelection, error,
) {
	return verifyLandmarkRelativeWithPolicy(der, policy, false)
}

// VerifyLandmarkRelativeForLifecycleWithPolicy defers only leaf expiry for
// renewal/rekey. The retained landmark, policy and revocation remain current.
func VerifyLandmarkRelativeForLifecycleWithPolicy(der []byte, policy GenericTrust) (
	*x509.Certificate, GenericLandmarkSelection, error,
) {
	return verifyLandmarkRelativeWithPolicy(der, policy, true)
}

func verifyLandmarkRelativeWithPolicy(der []byte, policy GenericTrust, allowExpiredLeaf bool) (
	*x509.Certificate, GenericLandmarkSelection, error,
) {
	if err := policy.Validate(); err != nil {
		return nil, GenericLandmarkSelection{}, err
	}
	parsed, err := parse(der, policy.Certificate.Limits)
	if err != nil || parsed.LogNumber != policy.Certificate.LogNumber {
		return nil, GenericLandmarkSelection{}, ErrCertificate
	}
	selected, err := policy.SelectLandmark(parsed.Index)
	if err != nil || parsed.Proof.Subtree != selected.Interval ||
		selected.ExpiresAt.Before(parsed.Certificate.NotAfter) {
		return nil, GenericLandmarkSelection{}, ErrCertificate
	}
	if err := verifyCertificateBasics(parsed, policy.Certificate, allowExpiredLeaf); err != nil {
		return nil, GenericLandmarkSelection{}, err
	}
	root, err := merkle.EvaluateInclusion(parsed.Proof.Subtree.Start,
		parsed.Proof.Subtree.End, parsed.Index,
		merkle.LeafHash(parsed.Entry), parsed.Proof.Inclusion)
	if err != nil || !bytes.Equal(root[:], selected.hash[:]) {
		return nil, GenericLandmarkSelection{}, ErrCertificate
	}
	return parsed.Certificate, selected, nil
}
