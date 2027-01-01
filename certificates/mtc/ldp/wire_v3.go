// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"

// FormatMarkerV3 explicitly identifies the experimental compact-head profile.
// It is not an LDP-00 encoding and is never detected as a fallback to version 1.
const FormatMarkerV3 = "LDPA0003"

// ResponseV3 has at most two distinct proof roles toward one checkpoint.
// Landmarks are distribution observations, not independently signed metadata.
// Companion is required precisely when the other canonical subtree is nonempty
// for complete-landmark acquisition; semantic verification enforces this rule.
type ResponseV3 struct {
	Landmarks   []byte
	Checkpoint  Checkpoint
	Certificate SubtreeProof
	Snapshot    [32]byte
	Window      merkle.Partition
	Companion   *SubtreeProof
}

func limitsV3(limits Limits) (Limits, error) {
	if !limits.valid() {
		return Limits{}, ErrLimit
	}
	limits.MaxHashesPerProof = min(limits.MaxHashesPerProof, 96)
	return limits, nil
}

func singleProofV3(data []byte, limits Limits) (SubtreeProof, error) {
	limits.MaxProofs = 1
	proofs, err := parseProofs(data, limits)
	if err != nil {
		return SubtreeProof{}, err
	}
	return proofs[0], nil
}

// ParseResponseV3 parses bounded syntax only, retaining absent versus empty.
// No signature, hash or landmark metadata gains trust through decoding.
func ParseResponseV3(data []byte, bounds Limits) (ResponseV3, error) {
	result, err := parseObservationV3(data, bounds)
	if err != nil {
		return ResponseV3{}, err
	}
	return result, nil
}

func parseObservationV3(data []byte, bounds Limits) (ResponseV3, error) {
	limits, err := limitsV3(bounds)
	if err != nil || len(data) > limits.MaxResponseBytes {
		return ResponseV3{}, ErrLimit
	}
	d := decoder{data: data}
	marker, err := d.take(len(FormatMarkerV3))
	if err != nil || string(marker) != FormatMarkerV3 {
		return ResponseV3{}, ErrEncoding
	}
	landmarks, err := d.vector(3, limits.MaxLandmarkBytes)
	if err != nil {
		return ResponseV3{}, ErrEncoding
	}
	wire, err := d.vector(3, limits.MaxCheckpointBytes)
	if err != nil {
		return ResponseV3{}, err
	}
	checkpoint, err := parseCheckpoint(wire, limits)
	if err != nil {
		return ResponseV3{}, err
	}
	result := ResponseV3{Checkpoint: checkpoint}
	wire, err = d.vector(2, 65535)
	if err != nil {
		return result, err
	}
	// A framed but invalid branch cannot hide independent proofs later in
	// the response. Preserve the error so no such response can be admitted.
	var branchErr error
	result.Certificate, branchErr = singleProofV3(wire, limits)
	present, err := d.number(1)
	if err != nil || present > 1 {
		return result, ErrEncoding
	}
	if present == 1 {
		wire, err = d.vector(2, 65535)
		if err != nil {
			return result, err
		}
		if limits.MaxProofs < 2 {
			branchErr = ErrEncoding
		} else if companion, err := singleProofV3(wire, limits); err != nil {
			branchErr = err
		} else {
			result.Companion = &companion
		}
	}
	id, err := d.take(32)
	if err != nil {
		return result, err
	}
	copy(result.Snapshot[:], id)
	result.Window, err = decodePartition(&d, 6)
	if branchErr != nil {
		return result, branchErr
	}
	if err != nil || result.Snapshot == ([32]byte{}) || d.pos != len(data) || len(landmarks) == 0 {
		return result, ErrEncoding
	}
	result.Landmarks = append([]byte(nil), landmarks...)
	return result, nil
}

// MarshalResponseV3 applies the same bounds as the decoder. It performs no
// signing, key lookup or semantic authentication of the supplied values.
func MarshalResponseV3(value ResponseV3, bounds Limits) ([]byte, error) {
	limits, err := limitsV3(bounds)
	if err != nil || len(value.Landmarks) == 0 || len(value.Landmarks) > limits.MaxLandmarkBytes {
		return nil, ErrLimit
	}
	checkpoint, err := marshalCheckpoint(value.Checkpoint, limits)
	if err != nil {
		return nil, err
	}
	proof, err := marshalProofs([]SubtreeProof{value.Certificate}, limits)
	if err != nil {
		return nil, err
	}
	data := append([]byte(nil), FormatMarkerV3...)
	data = appendVector(data, value.Landmarks, 3)
	data = appendVector(data, checkpoint, 3)
	data = appendVector(data, proof, 2)
	count := 1
	if value.Companion == nil {
		data = append(data, 0)
	} else {
		count++
		proof, err := marshalProofs([]SubtreeProof{*value.Companion}, limits)
		if err != nil {
			return nil, err
		}
		data = append(data, 1)
		data = appendVector(data, proof, 2)
	}
	if value.Snapshot == ([32]byte{}) {
		return nil, ErrEncoding
	}
	data, err = appendPartition(append(data, value.Snapshot[:]...), value.Window, 6)
	if err != nil {
		return nil, err
	}
	if count > limits.MaxProofs || len(data) > limits.MaxResponseBytes {
		return nil, ErrLimit
	}
	return data, nil
}
