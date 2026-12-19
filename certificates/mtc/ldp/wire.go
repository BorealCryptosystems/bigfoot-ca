// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ldp encodes an explicitly marked amendment candidate to the MTC
// LDP draft. Each checkpoint cosignature carries its actual signing time.
// Parsing establishes syntax only; callers must authenticate every signature
// and verify every subtree consistency proof.
package ldp

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrEncoding = errors.New("mtc ldp: invalid response encoding")
var ErrLimit = errors.New("mtc ldp: response exceeds configured limit")

const maxVector24 = (1 << 24) - 1
const maxUint48 = (1 << 48) - 1

// FormatMarker prevents an amended response from being mistaken for LDP -00.
const FormatMarker = "LDPA0001"

// Limits bounds each untrusted vector before allocation. The caller chooses
// limits appropriate to its configured authority and network boundary.
type Limits struct {
	MaxResponseBytes   int
	MaxLandmarkBytes   int
	MaxCheckpointBytes int
	MaxProofs          int
	MaxHashesPerProof  int
	MaxSignatures      int
}

func (limits Limits) valid() bool {
	return limits.MaxResponseBytes > 0 &&
		limits.MaxLandmarkBytes > 0 &&
		limits.MaxCheckpointBytes > 0 &&
		limits.MaxProofs > 0 &&
		limits.MaxHashesPerProof > 0 &&
		limits.MaxSignatures > 0 &&
		limits.MaxLandmarkBytes <= maxVector24 &&
		limits.MaxCheckpointBytes <= maxVector24 &&
		limits.MaxProofs <= 65535 &&
		limits.MaxHashesPerProof <= 2047
}

// TimedCosignature binds one signature to its actual production second.
type TimedCosignature struct {
	ID        []byte
	Timestamp uint64
	Signature []byte
}

// Checkpoint is a complete-tree root with independently timed signatures.
// Log origin is supplied by the trust policy, not by this wire structure.
type Checkpoint struct {
	Size       uint64
	Root       merkle.Hash
	Signatures []TimedCosignature
}

// SubtreeProof links a source subtree to a larger complete tree.
type SubtreeProof struct {
	Source      merkle.Interval
	SourceRoot  merkle.Hash
	TargetSize  uint64
	TargetRoot  merkle.Hash
	Consistency []merkle.Hash
}

// Response contains the C2SP active-landmark text profile, one signed
// checkpoint, and an ordered chain of subtree consistency proofs.
type Response struct {
	Landmarks  []byte
	Checkpoint Checkpoint
	Proofs     []SubtreeProof
}

type decoder struct {
	data []byte
	pos  int
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.data)-d.pos {
		return nil, ErrEncoding
	}
	value := d.data[d.pos : d.pos+n]
	d.pos += n
	return value, nil
}

func (d *decoder) number(width int) (uint64, error) {
	value, err := d.take(width)
	if err != nil {
		return 0, err
	}
	var result uint64
	for _, octet := range value {
		result = result<<8 | uint64(octet)
	}
	return result, nil
}

func (d *decoder) vector(width, maximum int) ([]byte, error) {
	length, err := d.number(width)
	if err != nil {
		return nil, err
	}
	if length > uint64(maximum) {
		return nil, ErrLimit
	}
	return d.take(int(length))
}

func appendNumber(dst []byte, value uint64, width int) []byte {
	for shift := (width - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(value>>shift))
	}
	return dst
}

func appendVector(dst, value []byte, width int) []byte {
	dst = appendNumber(dst, uint64(len(value)), width)
	return append(dst, value...)
}

func cosignerLess(left, right []byte) bool {
	if len(left) != len(right) {
		return len(left) < len(right)
	}
	return bytes.Compare(left, right) < 0
}

func parseSignatures(data []byte, maximum int) ([]TimedCosignature, error) {
	d := decoder{data: data}
	var signatures []TimedCosignature
	for d.pos < len(data) {
		if len(signatures) >= maximum {
			return nil, ErrLimit
		}
		timestamp, err := d.number(8)
		if err != nil || timestamp == 0 {
			return nil, ErrEncoding
		}
		id, err := d.vector(1, 255)
		if err != nil || len(id) == 0 {
			return nil, ErrEncoding
		}
		if len(signatures) > 0 &&
			!cosignerLess(signatures[len(signatures)-1].ID, id) {
			return nil, ErrEncoding
		}
		value, err := d.vector(2, 65535)
		if err != nil || len(value) == 0 {
			return nil, ErrEncoding
		}
		signatures = append(signatures, TimedCosignature{
			ID:        append([]byte(nil), id...),
			Timestamp: timestamp,
			Signature: append([]byte(nil), value...),
		})
	}
	if len(signatures) == 0 {
		return nil, ErrEncoding
	}
	return signatures, nil
}

func marshalSignatures(signatures []TimedCosignature,
	maximum int,
) ([]byte, error) {
	if len(signatures) == 0 || len(signatures) > maximum {
		return nil, ErrLimit
	}
	var data []byte
	for index, signature := range signatures {
		if signature.Timestamp == 0 ||
			len(signature.ID) == 0 || len(signature.ID) > 255 ||
			len(signature.Signature) == 0 || len(signature.Signature) > 65535 ||
			index > 0 && !cosignerLess(signatures[index-1].ID, signature.ID) {
			return nil, ErrEncoding
		}
		if len(data)+11+len(signature.ID)+len(signature.Signature) > maxVector24 {
			return nil, ErrLimit
		}
		data = binary.BigEndian.AppendUint64(data, signature.Timestamp)
		data = appendVector(data, signature.ID, 1)
		data = appendVector(data, signature.Signature, 2)
	}
	return data, nil
}

func parseCheckpoint(data []byte, limits Limits) (Checkpoint, error) {
	d := decoder{data: data}
	size, err := d.number(6)
	if err != nil || size == 0 || size > merkle.MaxTreeSize {
		return Checkpoint{}, ErrEncoding
	}
	root, err := d.take(32)
	if err != nil {
		return Checkpoint{}, err
	}
	signaturesWire, err := d.vector(3, limits.MaxCheckpointBytes)
	if err != nil || d.pos != len(data) {
		return Checkpoint{}, ErrEncoding
	}
	signatures, err := parseSignatures(signaturesWire, limits.MaxSignatures)
	if err != nil {
		return Checkpoint{}, err
	}
	var hash merkle.Hash
	copy(hash[:], root)
	return Checkpoint{
		Size: size, Root: hash,
		Signatures: signatures,
	}, nil
}

func marshalCheckpoint(value Checkpoint, limits Limits) ([]byte, error) {
	if value.Size == 0 || value.Size > maxUint48 {
		return nil, ErrEncoding
	}
	signatures, err := marshalSignatures(value.Signatures,
		limits.MaxSignatures)
	if err != nil {
		return nil, err
	}
	data := appendNumber(nil, value.Size, 6)
	data = append(data, value.Root[:]...)
	data = appendVector(data, signatures, 3)
	if len(data) > limits.MaxCheckpointBytes {
		return nil, ErrLimit
	}
	return data, nil
}

func parseProofs(data []byte, limits Limits) ([]SubtreeProof, error) {
	d := decoder{data: data}
	var proofs []SubtreeProof
	for d.pos < len(data) {
		if len(proofs) >= limits.MaxProofs {
			return nil, ErrLimit
		}
		start, err := d.number(6)
		if err != nil {
			return nil, err
		}
		end, err := d.number(6)
		if err != nil || start == end || !merkle.ValidSubtree(start, end) {
			return nil, ErrEncoding
		}
		sourceRoot, err := d.take(32)
		if err != nil {
			return nil, err
		}
		targetSize, err := d.number(6)
		if err != nil || targetSize < end || targetSize > merkle.MaxTreeSize {
			return nil, ErrEncoding
		}
		targetRoot, err := d.take(32)
		if err != nil {
			return nil, err
		}
		hashesWire, err := d.vector(2, limits.MaxHashesPerProof*32)
		if err != nil || len(hashesWire)%32 != 0 {
			return nil, ErrEncoding
		}
		proof := SubtreeProof{
			Source:      merkle.Interval{Start: start, End: end},
			TargetSize:  targetSize,
			Consistency: make([]merkle.Hash, len(hashesWire)/32),
		}
		copy(proof.SourceRoot[:], sourceRoot)
		copy(proof.TargetRoot[:], targetRoot)
		for index := range proof.Consistency {
			copy(proof.Consistency[index][:], hashesWire[index*32:(index+1)*32])
		}
		proofs = append(proofs, proof)
	}
	if len(proofs) == 0 {
		return nil, ErrEncoding
	}
	return proofs, nil
}

func marshalProofs(proofs []SubtreeProof, limits Limits) ([]byte, error) {
	if len(proofs) == 0 || len(proofs) > limits.MaxProofs {
		return nil, ErrLimit
	}
	var data []byte
	for _, proof := range proofs {
		if proof.Source.Start == proof.Source.End ||
			!merkle.ValidSubtree(proof.Source.Start, proof.Source.End) ||
			proof.Source.End > maxUint48 ||
			proof.TargetSize < proof.Source.End ||
			proof.TargetSize > maxUint48 ||
			len(proof.Consistency) > limits.MaxHashesPerProof {
			return nil, ErrEncoding
		}
		needed := 6 + 6 + 32 + 6 + 32 + 2 + len(proof.Consistency)*32
		if needed > 65535-len(data) {
			return nil, ErrLimit
		}
		data = appendNumber(data, proof.Source.Start, 6)
		data = appendNumber(data, proof.Source.End, 6)
		data = append(data, proof.SourceRoot[:]...)
		data = appendNumber(data, proof.TargetSize, 6)
		data = append(data, proof.TargetRoot[:]...)
		data = appendNumber(data, uint64(len(proof.Consistency)*32), 2)
		for _, hash := range proof.Consistency {
			data = append(data, hash[:]...)
		}
	}
	return data, nil
}

// ParseResponse rejects oversized, noncanonical and trailing wire data. It
// does not confer trust on landmarks, checkpoint signatures or proofs.
func ParseResponse(data []byte, limits Limits) (Response, error) {
	if !limits.valid() || len(data) > limits.MaxResponseBytes {
		return Response{}, ErrLimit
	}
	d := decoder{data: data}
	marker, err := d.take(len(FormatMarker))
	if err != nil || string(marker) != FormatMarker {
		return Response{}, ErrEncoding
	}
	landmarks, err := d.vector(3, limits.MaxLandmarkBytes)
	if err != nil || len(landmarks) == 0 {
		return Response{}, ErrEncoding
	}
	checkpointWire, err := d.vector(3, limits.MaxCheckpointBytes)
	if err != nil {
		return Response{}, err
	}
	checkpoint, err := parseCheckpoint(checkpointWire, limits)
	if err != nil {
		return Response{}, err
	}
	proofsWire, err := d.vector(2, 65535)
	if err != nil || d.pos != len(data) {
		return Response{}, ErrEncoding
	}
	proofs, err := parseProofs(proofsWire, limits)
	if err != nil {
		return Response{}, err
	}
	return Response{
		Landmarks:  append([]byte(nil), landmarks...),
		Checkpoint: checkpoint,
		Proofs:     proofs,
	}, nil
}

// MarshalResponse applies the same vector bounds to locally produced data.
func MarshalResponse(value Response, limits Limits) ([]byte, error) {
	if !limits.valid() || len(value.Landmarks) == 0 ||
		len(value.Landmarks) > limits.MaxLandmarkBytes {
		return nil, ErrLimit
	}
	checkpointWire, err := marshalCheckpoint(value.Checkpoint, limits)
	if err != nil {
		return nil, err
	}
	proofsWire, err := marshalProofs(value.Proofs, limits)
	if err != nil {
		return nil, err
	}
	data := append([]byte(nil), FormatMarker...)
	data = appendVector(data, value.Landmarks, 3)
	data = appendVector(data, checkpointWire, 3)
	data = appendVector(data, proofsWire, 2)
	if len(data) > limits.MaxResponseBytes {
		return nil, ErrLimit
	}
	return data, nil
}
