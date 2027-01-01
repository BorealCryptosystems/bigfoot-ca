// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const maxGenerationActiveLandmarks = 256

// GenerationLandmark describes one active landmark at ValidatedAt, without
// asserting a trusted hash. Sizes are log entry counts and expiry is UTC Unix
// seconds. An active suffix may start after already expired landmarks.
type GenerationLandmark struct {
	Number       uint64
	PreviousSize uint64
	Size         uint64
	ExpiresAt    int64
}

// GenerationLog describes the complete active list claimed by the producer
// and the retained prefix of that list. Completeness is an operator/service
// assurance, not something the JSON parser can prove. Retained roots need
// actual validation under the generation's new policy before installation.
type GenerationLog struct {
	Number      uint16
	ValidatedAt int64
	Active      []GenerationLandmark
	Retained    []certificate.GenericLandmark `json:",omitempty"`
	// ValidatedCheckpointV1 is the exact reference used by a delegated
	// validator for all retained roots in this log. The independently
	// approved document digest binds this reference to the log and roots.
	// A later publisher head must never replace it.
	ValidatedCheckpointV1 *GenerationHead `json:",omitempty"`
}

func (document TrustGenerationV1) validateLogs(now time.Time) error {
	if len(document.Logs) > maxGenerationActiveLandmarks {
		return ErrLimit
	}
	activeCount := 0
	var previousLog uint16
	for _, log := range document.Logs {
		if log.Number <= previousLog || log.Number < document.LogRange.First || log.Number > document.LogRange.Last ||
			log.ValidatedAt <= 0 || log.ValidatedAt > now.Unix() || len(log.Active) == 0 ||
			len(log.Active) > maxGenerationActiveLandmarks-activeCount || len(log.Retained) > len(log.Active) {
			return ErrState
		}
		if document.Continuity != nil && document.Validation.Mode == "delegated" && len(log.Retained) > 0 {
			n := log.ValidatedCheckpointV1
			if n == nil || n.Log != log.Number || n.Size == 0 || n.Size > merkle.MaxTreeSize ||
				n.Size < log.Retained[len(log.Retained)-1].Size {
				return ErrContinuityProof
			}
		} else if log.ValidatedCheckpointV1 != nil {
			return ErrState
		}
		activeCount += len(log.Active)
		for i, landmark := range log.Active {
			if landmark.Number == 0 || landmark.PreviousSize >= landmark.Size || landmark.Size > merkle.MaxTreeSize ||
				landmark.ExpiresAt <= log.ValidatedAt {
				return ErrState
			}
			if i == 0 {
				if landmark.PreviousSize == 0 && landmark.Number != 1 {
					return ErrState
				}
			} else {
				previous := log.Active[i-1]
				if landmark.Number != previous.Number+1 || landmark.PreviousSize != previous.Size || landmark.ExpiresAt < previous.ExpiresAt {
					return ErrState
				}
			}
			if i < len(log.Retained) {
				if err := validateGenerationLandmark(landmark, log.Retained[i]); err != nil {
					return err
				}
			}
		}
		previousLog = log.Number
	}
	return nil
}

func validateGenerationLandmark(description GenerationLandmark, retained certificate.GenericLandmark) error {
	if retained.Number != description.Number || retained.PreviousSize != description.PreviousSize ||
		retained.Size != description.Size || retained.ExpiresAt != description.ExpiresAt {
		return ErrState
	}
	left, right, err := merkle.Cover(description.PreviousSize, description.Size)
	if err != nil {
		return ErrState
	}
	expected := []merkle.Interval{left}
	if right.Start != right.End {
		expected = append(expected, right)
	}
	if len(retained.Subtrees) != len(expected) {
		return ErrState
	}
	for i, subtree := range retained.Subtrees {
		if subtree.Start != expected[i].Start || subtree.End != expected[i].End || len(subtree.Hash) != len(merkle.Hash{}) {
			return ErrState
		}
	}
	return nil
}

// The publisher verifies the paths to this target. The recipient checks
// the same target under its own quorum, history and conflict policy.
// Ephemeral acquisitions have no Active list and always verify paths locally.
func (log GenerationLog) checkValidationTarget(document TrustGenerationV1, evidence GenerationLogEvidence) error {
	if document.Continuity == nil || document.Validation.Mode != "delegated" || len(log.Retained) == 0 || len(log.Active) == 0 {
		return nil
	}
	target := log.ValidatedCheckpointV1
	if target == nil || target.Log != log.Number || target.Log != evidence.Number || target.Size != evidence.Size || target.Root != evidence.Root {
		return ErrContinuityProof
	}
	return nil
}
