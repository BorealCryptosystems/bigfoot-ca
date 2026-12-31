// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"crypto/sha256"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const (
	objectMarkerV3 = "LDPO0003"
	objectHeaderV3 = 8 + 32 + 1 + 6 + 1 + 64
)

// SnapshotID binds every response to the same public envelope for one log.
// The caller rejects a zero result. The authenticated checkpoint, rather than
// the snapshot identifier, establishes the expected Merkle root.
func SnapshotID(origin string, r ResponseV3) [32]byte {
	if len(origin) == 0 || len(origin) > 65535 || len(r.Landmarks) == 0 || len(r.Landmarks) > maxVector24 ||
		len(r.Window.Cuts) < 2 || r.Window.Cuts[len(r.Window.Cuts)-1] != r.Checkpoint.Size {
		return [32]byte{}
	}
	cp, err := marshalCheckpoint(r.Checkpoint, Limits{MaxCheckpointBytes: maxVector24, MaxSignatures: len(r.Checkpoint.Signatures)})
	if err != nil {
		return [32]byte{}
	}
	window, err := appendPartition(nil, r.Window, 6)
	if err != nil {
		return [32]byte{}
	}
	digest := sha256.New()
	digest.Write([]byte(FormatMarkerV3))
	digest.Write(appendVector(nil, []byte(origin), 2))
	digest.Write(appendNumber(nil, uint64(len(r.Landmarks)), 3))
	digest.Write(r.Landmarks)
	digest.Write(appendNumber(nil, uint64(len(cp)), 3))
	digest.Write(cp)
	digest.Write(window)
	return [32]byte(digest.Sum(nil))
}

func appendPartition(b []byte, p merkle.Partition, maxCuts int) ([]byte, error) {
	if p.Version != 1 || len(p.Cuts) < 2 || len(p.Cuts) > maxCuts {
		return nil, ErrEncoding
	}
	want, err := merkle.PartitionHashCount(p.Cuts)
	if err != nil || len(p.Hashes) != want {
		return nil, ErrEncoding
	}
	b = appendNumber(append(b, 1), uint64(len(p.Cuts)), 2)
	for _, cut := range p.Cuts {
		b = appendNumber(b, cut, 6)
	}
	b = appendNumber(b, uint64(want), 2)
	for _, hash := range p.Hashes {
		b = append(b, hash[:]...)
	}
	return b, nil
}

// The partition always ends its container. Validate its exact geometry
// and remaining byte budget before allocating the hash slice.
func decodePartition(d *decoder, maxCuts int) (merkle.Partition, error) {
	v, err := d.number(1)
	if err != nil || v != 1 {
		return merkle.Partition{}, ErrEncoding
	}
	n, err := d.number(2)
	if err != nil || n < 2 || int(n) > maxCuts || n > merkle.MaxPartitionCuts || int(n)*6 > len(d.data)-d.pos {
		return merkle.Partition{}, ErrEncoding
	}
	p := merkle.Partition{Version: 1, Cuts: make([]uint64, n)}
	for i := range p.Cuts {
		p.Cuts[i], err = d.number(6)
		if err != nil {
			return merkle.Partition{}, ErrEncoding
		}
	}
	want, err := merkle.PartitionHashCount(p.Cuts)
	if err != nil {
		return merkle.Partition{}, ErrEncoding
	}
	m, err := d.number(2)
	if err != nil || int(m) != want || want*32 != len(d.data)-d.pos {
		return merkle.Partition{}, ErrEncoding
	}
	p.Hashes = make([]merkle.Hash, want)
	for i := range p.Hashes {
		copy(p.Hashes[i][:], d.data[d.pos:d.pos+32])
		d.pos += 32
	}
	return p, nil
}

// ObjectV3 carries unauthenticated public data. Readers compare status
// and mask with the descriptor, reconstruct the expected cuts from local
// policy, and check both authenticated roots before trusting an object.
type ObjectV3 struct {
	Mask      [64]byte
	Status    uint8
	Partition merkle.Partition
}

func objectHeader(r ObjectRequest, mask [64]byte, status uint8) ([]byte, error) {
	code := r.code()
	if code == 0 || status > 2 || status == 0 && mask != ([64]byte{}) ||
		(r.Kind == "window" && status != 0) || (r.Kind == "compact" && status == 0) {
		return nil, ErrEncoding
	}
	// Neither the empty prefix nor the largest possible target can ever
	// start a nonempty historical transition.
	if r.Block == 0 && mask[0]&1 != 0 || r.Block == maxUint48/512 && mask[63]&128 != 0 {
		return nil, ErrEncoding
	}
	b := append([]byte(objectMarkerV3), r.Snapshot[:]...)
	b = appendNumber(append(b, code), r.Block, 6)
	return append(append(b, status), mask[:]...), nil
}

func objectCutLimit(kind string) int {
	if kind == "window" {
		return 14
	}
	return merkle.MaxPartitionCuts
}

// MarshalObjectV3 uses the request coordinates verbatim. Descriptors
// contain only the common header, even if the index is unavailable.
func MarshalObjectV3(r ObjectRequest, mask [64]byte, status uint8, p merkle.Partition) ([]byte, error) {
	b, err := objectHeader(r, mask, status)
	if err != nil {
		return nil, err
	}
	if r.Kind == "descriptor" {
		if p.Version != 0 || len(p.Cuts) != 0 || len(p.Hashes) != 0 {
			return nil, ErrEncoding
		}
		return b, nil
	}
	b, err = appendPartition(b, p, objectCutLimit(r.Kind))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxObjectBytesV3 {
		return nil, ErrLimit
	}
	return b, nil
}

// ParseObjectV3 matches the entire header against the expected request.
// Decoded fields own their memory. No hash gets authenticated by this step.
func ParseObjectV3(r ObjectRequest, data []byte) (ObjectV3, error) {
	if len(data) < objectHeaderV3 || len(data) > MaxObjectBytesV3 {
		return ObjectV3{}, ErrEncoding
	}
	obj := ObjectV3{Status: data[47]}
	copy(obj.Mask[:], data[48:objectHeaderV3])
	header, err := objectHeader(r, obj.Mask, obj.Status)
	if err != nil || !bytes.Equal(header, data[:objectHeaderV3]) {
		return ObjectV3{}, ErrEncoding
	}
	if r.Kind == "descriptor" {
		if len(data) != objectHeaderV3 {
			return ObjectV3{}, ErrEncoding
		}
		return obj, nil
	}
	obj.Partition, err = decodePartition(&decoder{data: data, pos: objectHeaderV3}, objectCutLimit(r.Kind))
	if err != nil {
		return ObjectV3{}, err
	}
	return obj, nil
}
