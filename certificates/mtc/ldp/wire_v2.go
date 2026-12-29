// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"

// FormatMarkerV2 explicitly identifies the experimental compact-head profile.
// It is not an LDP-00 encoding and is never detected as a fallback to version 1.
const FormatMarkerV2 = "LDPA0002"

// HeadConsistencyProof carries only hashes. Source size/root come from the
// request and the local captured head; target size/root come from the signed
// checkpoint. A non-nil pointer with no hashes is a present, empty proof.
type HeadConsistencyProof struct {
	Hashes []merkle.Hash
}

// ResponseV2 has at most three distinct proof roles toward one checkpoint.
// Landmarks are distribution observations, not independently signed metadata.
// Companion is required precisely when the other canonical subtree is nonempty
// for complete-landmark acquisition; semantic verification enforces this rule.
type ResponseV2 struct {
	Landmarks   []byte
	Checkpoint  Checkpoint
	Certificate SubtreeProof
	Head        *HeadConsistencyProof
	Companion   *SubtreeProof
}

func limitsV2(limits Limits) (Limits, error) {
	if !limits.valid() {
		return Limits{}, ErrLimit
	}
	limits.MaxHashesPerProof = min(limits.MaxHashesPerProof, 96)
	return limits, nil
}

func singleProofV2(data []byte, limits Limits) (SubtreeProof, error) {
	limits.MaxProofs = 1
	proofs, err := parseProofs(data, limits)
	if err != nil {
		return SubtreeProof{}, err
	}
	return proofs[0], nil
}

// ParseResponseV2 parses bounded syntax only, retaining absent versus empty.
// No signature, hash or landmark metadata gains trust through decoding.
func ParseResponseV2(data []byte, bounds Limits) (ResponseV2, error) {
	limits, err := limitsV2(bounds)
	if err != nil || len(data) > limits.MaxResponseBytes {
		return ResponseV2{}, ErrLimit
	}
	d := decoder{data: data}
	marker, err := d.take(len(FormatMarkerV2))
	if err != nil || string(marker) != FormatMarkerV2 {
		return ResponseV2{}, ErrEncoding
	}
	landmarks, err := d.vector(3, limits.MaxLandmarkBytes)
	if err != nil || len(landmarks) == 0 {
		return ResponseV2{}, ErrEncoding
	}
	wire, err := d.vector(3, limits.MaxCheckpointBytes)
	if err != nil {
		return ResponseV2{}, err
	}
	checkpoint, err := parseCheckpoint(wire, limits)
	if err != nil {
		return ResponseV2{}, err
	}
	wire, err = d.vector(2, 65535)
	if err != nil {
		return ResponseV2{}, err
	}
	proof, err := singleProofV2(wire, limits)
	if err != nil {
		return ResponseV2{}, err
	}
	result := ResponseV2{Landmarks: append([]byte(nil), landmarks...), Checkpoint: checkpoint, Certificate: proof}
	count := 1
	present, err := d.number(1)
	if err != nil || present > 1 {
		return ResponseV2{}, ErrEncoding
	}
	if present == 1 {
		count++
		wire, err = d.vector(2, limits.MaxHashesPerProof*32)
		if err != nil || len(wire)%32 != 0 {
			return ResponseV2{}, ErrEncoding
		}
		result.Head = &HeadConsistencyProof{Hashes: make([]merkle.Hash, len(wire)/32)}
		for i := range result.Head.Hashes {
			copy(result.Head.Hashes[i][:], wire[i*32:(i+1)*32])
		}
	}
	present, err = d.number(1)
	if err != nil || present > 1 {
		return ResponseV2{}, ErrEncoding
	}
	if present == 1 {
		count++
		wire, err = d.vector(2, 65535)
		if err != nil {
			return ResponseV2{}, err
		}
		companion, err := singleProofV2(wire, limits)
		if err != nil {
			return ResponseV2{}, err
		}
		result.Companion = &companion
	}
	if d.pos != len(data) || count > limits.MaxProofs {
		return ResponseV2{}, ErrEncoding
	}
	return result, nil
}

// MarshalResponseV2 applies the same bounds as the decoder. It performs no
// signing, key lookup or semantic authentication of the supplied values.
func MarshalResponseV2(value ResponseV2, bounds Limits) ([]byte, error) {
	limits, err := limitsV2(bounds)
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
	data := append([]byte(nil), FormatMarkerV2...)
	data = appendVector(data, value.Landmarks, 3)
	data = appendVector(data, checkpoint, 3)
	data = appendVector(data, proof, 2)
	count := 1
	if value.Head == nil {
		data = append(data, 0)
	} else {
		count++
		if len(value.Head.Hashes) > limits.MaxHashesPerProof {
			return nil, ErrLimit
		}
		data = append(data, 1)
		data = appendNumber(data, uint64(len(value.Head.Hashes)*32), 2)
		for _, hash := range value.Head.Hashes {
			data = append(data, hash[:]...)
		}
	}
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
	if count > limits.MaxProofs || len(data) > limits.MaxResponseBytes {
		return nil, ErrLimit
	}
	return data, nil
}
