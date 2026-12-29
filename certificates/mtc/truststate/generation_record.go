// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const (
	generationRecordVersion    = 1
	generationRecordFixedBytes = 154
	generationHeadBytes        = 42
	generationRangeBytes       = 17
)

type generationRevocation uint8

const (
	generationRevocationUnspecified generationRevocation = iota
	generationRevocationNotRequired
	generationRevocationCRL
)

type generationValidation uint8

const (
	generationValidationUnspecified generationValidation = iota
	generationValidationLocal
	generationValidationDelegated
)

type generationAssurance struct {
	Mode generationValidation
	SPKI [32]byte
}

type generationCRL struct {
	Number  uint64
	DERHash [32]byte
}

type generationHead struct {
	Log  uint16
	Size uint64
	Root merkle.Hash
}

// The nine-byte exclusive endpoint represents 2^64 without truncation.
// Ranges are sorted and coalesced; adjacent intervals are not canonical.
type generationRange struct {
	Start uint64
	End   [9]byte
}

// generationSecurity is a serialized state record, not proof of validation.
// Only the preparation and installation paths may establish trusted state.
type generationSecurity struct {
	Identity   [32]byte
	Version    uint64
	Digest     [32]byte
	Revocation generationRevocation
	CRL        *generationCRL
	Assurance  generationAssurance
	Heads      []generationHead
	Ranges     []generationRange
}

// The caller derives MaxHeads from its permitted logs and retained historical
// heads. Limits bound allocation before decoding either variable-length list.
type generationRecordLimits struct {
	MaxHeads  int
	MaxRanges int
}

func (limits generationRecordLimits) maxBytes() (int, error) {
	if limits.MaxHeads < 1 || limits.MaxHeads > math.MaxUint16 || limits.MaxRanges < 0 {
		return 0, ErrLimit
	}
	base := generationRecordFixedBytes + generationHeadBytes*limits.MaxHeads
	if limits.MaxRanges > (database.MaxBoundedGetValueBytes-base)/generationRangeBytes {
		return 0, ErrLimit
	}
	return base + generationRangeBytes*limits.MaxRanges, nil
}

func (record generationSecurity) validate(limits generationRecordLimits) error {
	if _, err := limits.maxBytes(); err != nil {
		return err
	}
	if record.Version == 0 || len(record.Heads) > limits.MaxHeads || len(record.Ranges) > limits.MaxRanges {
		return ErrState
	}
	if record.Revocation != generationRevocationNotRequired && record.Revocation != generationRevocationCRL {
		return ErrState
	}
	if record.CRL != nil && record.CRL.Number > math.MaxInt64 {
		return ErrState
	}
	switch record.Assurance.Mode {
	case generationValidationLocal:
		if record.Assurance.SPKI != ([32]byte{}) {
			return ErrState
		}
	case generationValidationDelegated:
		// SPKI is compared with the independently approved TLS peer at
		// preparation. A record alone never authenticates that peer.
	default:
		return ErrState
	}
	for i, head := range record.Heads {
		if head.Log == 0 || head.Size > merkle.MaxTreeSize ||
			i > 0 && record.Heads[i-1].Log >= head.Log ||
			head.Size == 0 && head.Root != merkle.EmptyHash() {
			return ErrState
		}
	}
	for i, interval := range record.Ranges {
		var start [9]byte
		binary.BigEndian.PutUint64(start[1:], interval.Start)
		if interval.End[0] > 1 || interval.End[0] == 1 && interval.End != ([9]byte{1}) ||
			bytes.Compare(start[:], interval.End[:]) >= 0 ||
			i > 0 && bytes.Compare(record.Ranges[i-1].End[:], start[:]) >= 0 {
			return ErrState
		}
	}
	return nil
}

func encodeGenerationSecurity(record generationSecurity, limits generationRecordLimits) ([]byte, error) {
	if err := record.validate(limits); err != nil {
		return nil, err
	}
	size := generationRecordFixedBytes + generationHeadBytes*len(record.Heads) + generationRangeBytes*len(record.Ranges)
	data := make([]byte, 0, size)
	data = append(data, generationRecordVersion)
	data = append(data, record.Identity[:]...)
	data = binary.BigEndian.AppendUint64(data, record.Version)
	data = append(data, record.Digest[:]...)
	data = append(data, byte(record.Revocation))
	if record.CRL == nil {
		data = append(data, make([]byte, 41)...)
	} else {
		data = append(data, 1)
		data = binary.BigEndian.AppendUint64(data, record.CRL.Number)
		data = append(data, record.CRL.DERHash[:]...)
	}
	data = append(data, byte(record.Assurance.Mode))
	data = append(data, record.Assurance.SPKI[:]...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(record.Heads)))
	for _, head := range record.Heads {
		data = binary.BigEndian.AppendUint16(data, head.Log)
		data = binary.BigEndian.AppendUint64(data, head.Size)
		data = append(data, head.Root[:]...)
	}
	data = binary.BigEndian.AppendUint32(data, uint32(len(record.Ranges)))
	for _, interval := range record.Ranges {
		data = binary.BigEndian.AppendUint64(data, interval.Start)
		data = append(data, interval.End[:]...)
	}
	return data, nil
}

func decodeGenerationSecurity(data []byte, limits generationRecordLimits) (generationSecurity, error) {
	maximum, err := limits.maxBytes()
	if err != nil {
		return generationSecurity{}, err
	}
	if len(data) < generationRecordFixedBytes || len(data) > maximum || data[0] != generationRecordVersion {
		return generationSecurity{}, ErrState
	}
	var record generationSecurity
	copy(record.Identity[:], data[1:33])
	record.Version = binary.BigEndian.Uint64(data[33:41])
	copy(record.Digest[:], data[41:73])
	record.Revocation = generationRevocation(data[73])
	switch data[74] {
	case 0:
		if !bytes.Equal(data[75:115], make([]byte, 40)) {
			return generationSecurity{}, ErrState
		}
	case 1:
		record.CRL = &generationCRL{Number: binary.BigEndian.Uint64(data[75:83])}
		copy(record.CRL.DERHash[:], data[83:115])
	default:
		return generationSecurity{}, ErrState
	}
	record.Assurance.Mode = generationValidation(data[115])
	copy(record.Assurance.SPKI[:], data[116:148])
	heads := int(binary.BigEndian.Uint16(data[148:150]))
	if heads > limits.MaxHeads || heads > (len(data)-generationRecordFixedBytes)/generationHeadBytes {
		return generationSecurity{}, ErrState
	}
	rangesOffset := 150 + generationHeadBytes*heads
	ranges := uint64(binary.BigEndian.Uint32(data[rangesOffset : rangesOffset+4]))
	if ranges > uint64(limits.MaxRanges) ||
		uint64(len(data)-rangesOffset-4) != ranges*generationRangeBytes {
		return generationSecurity{}, ErrState
	}
	// Lengths and the complete encoding are bounded before list allocation.
	record.Heads = make([]generationHead, heads)
	for i := range record.Heads {
		at := 150 + i*generationHeadBytes
		head := &record.Heads[i]
		head.Log = binary.BigEndian.Uint16(data[at : at+2])
		head.Size = binary.BigEndian.Uint64(data[at+2 : at+10])
		copy(head.Root[:], data[at+10:at+generationHeadBytes])
	}
	record.Ranges = make([]generationRange, int(ranges))
	for i := range record.Ranges {
		at := rangesOffset + 4 + i*generationRangeBytes
		record.Ranges[i].Start = binary.BigEndian.Uint64(data[at : at+8])
		copy(record.Ranges[i].End[:], data[at+8:at+generationRangeBytes])
	}
	if err := record.validate(limits); err != nil {
		return generationSecurity{}, err
	}
	return record, nil
}
