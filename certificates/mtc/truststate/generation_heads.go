// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"encoding/binary"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// GenerationHead is one durable reference checkpoint, not a trusted subtree.
// It contains no cosigner history. Size counts entries in the nonzero Log.
type GenerationHead struct {
	Log  uint16
	Size uint64
	Root merkle.Hash
}

// GenerationHeadsV1 is public destination state for constructing continuity
// proofs offline. It is not an approval or proof of a source's authenticity.
// Version zero is reserved for an empty new-instance destination and requires
// a zero digest and no heads. Logs are sorted and unique.
type GenerationHeadsV1 struct {
	Instance      [32]byte
	PolicyVersion uint64
	Digest        [32]byte
	Heads         []GenerationHead
}

const generationHeadsHeaderBytes = 75

func (value GenerationHeadsV1) validate() error {
	if len(value.Heads) > math.MaxUint16 || value.PolicyVersion == 0 &&
		(value.Digest != ([32]byte{}) || len(value.Heads) != 0) {
		return ErrState
	}
	for i, head := range value.Heads {
		if head.Log == 0 || head.Size > merkle.MaxTreeSize ||
			head.Size == 0 && head.Root != merkle.EmptyHash() ||
			i > 0 && value.Heads[i-1].Log >= head.Log {
			return ErrState
		}
	}
	return nil
}

// EncodeGenerationHeads emits a bounded binary format: version byte 1,
// instance[32], policy version uint64, digest[32], count uint16, then sorted
// (log uint16, size uint64, root[32]) entries. Integers are big endian. Keeping
// hashes binary lets every supported log fit without JSON expansion.
func EncodeGenerationHeads(value GenerationHeadsV1, maxBytes int) ([]byte, error) {
	if err := value.validate(); err != nil {
		return nil, err
	}
	size := generationHeadsHeaderBytes + generationHeadBytes*len(value.Heads)
	if maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes || size > maxBytes {
		return nil, ErrLimit
	}
	data := make([]byte, 0, size)
	data = append(data, 1)
	data = append(data, value.Instance[:]...)
	data = binary.BigEndian.AppendUint64(data, value.PolicyVersion)
	data = append(data, value.Digest[:]...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(value.Heads)))
	for _, head := range value.Heads {
		data = binary.BigEndian.AppendUint16(data, head.Log)
		data = binary.BigEndian.AppendUint64(data, head.Size)
		data = append(data, head.Root[:]...)
	}
	return data, nil
}

// DecodeGenerationHeads checks the entire length before allocating the list.
// It neither opens a journal nor modifies a destination or its trust.
func DecodeGenerationHeads(data []byte, maxBytes int) (GenerationHeadsV1, error) {
	var result GenerationHeadsV1
	if maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes ||
		len(data) < generationHeadsHeaderBytes || len(data) > maxBytes || data[0] != 1 {
		return result, ErrLimit
	}
	count := int(binary.BigEndian.Uint16(data[73:75]))
	if len(data)-generationHeadsHeaderBytes != count*generationHeadBytes {
		return result, ErrState
	}
	copy(result.Instance[:], data[1:33])
	result.PolicyVersion = binary.BigEndian.Uint64(data[33:41])
	copy(result.Digest[:], data[41:73])
	result.Heads = make([]GenerationHead, count)
	for i := range result.Heads {
		at := generationHeadsHeaderBytes + i*generationHeadBytes
		result.Heads[i].Log = binary.BigEndian.Uint16(data[at : at+2])
		result.Heads[i].Size = binary.BigEndian.Uint64(data[at+2 : at+10])
		copy(result.Heads[i].Root[:], data[at+10:at+42])
	}
	if err := result.validate(); err != nil {
		return GenerationHeadsV1{}, err
	}
	return result, nil
}

// ExportGenerationHeads observes the dominant anchor even after interrupted
// publication. It is read-only and does not make that pair usable for certificate
// verification. The operator keeps the exported file with its destination;
// later preparation checks consistency against the actual then-current heads.
func (store *GenerationStore) ExportGenerationHeads(ctx context.Context) (GenerationHeadsV1, error) {
	if store == nil {
		return GenerationHeadsV1{}, ErrState
	}
	captured, err := store.pair.capture(ctx)
	if err != nil {
		return GenerationHeadsV1{}, err
	}
	result := GenerationHeadsV1{Instance: store.pair.anchor.identity}
	var security generationSecurity
	switch status := captured.status.(type) {
	case generationEmpty:
		return result, nil
	case generationCurrent:
		security = status.security
	case generationInterrupted:
		security = status.security
	default:
		return GenerationHeadsV1{}, ErrState
	}
	result.PolicyVersion = security.Version
	result.Digest = security.Digest
	result.Heads = make([]GenerationHead, len(security.Heads))
	for i, head := range security.Heads {
		result.Heads[i] = GenerationHead{Log: head.Log, Size: head.Size, Root: head.Root}
	}
	return result, nil
}
