// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const (
	generationSecurityFormat   byte = 0x4d
	generationRecordFixedBytes      = 154
	generationHeadBytes             = 42
	generationRangeBytes            = 17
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
	Attestation [32]byte
	Resolved    []resolvedConflict
	Log         uint16
	Size        uint64
	Root        merkle.Hash
	Conflict    HeadConflict
	Additional  []HeadConflict
	Incomplete  bool
	PMax        GenerationHead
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
		if !head.validConflict() || head.Log == 0 || head.Size > merkle.MaxTreeSize ||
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

// ErrGenerationFormat identifies an incompatible domain marker or security
// encoding. No reader may replace such a record with a new initial state.
var ErrGenerationFormat = fmt.Errorf("%w: incompatible MTC generation format", ErrState)

// HeadConflict preserves the actual endpoints. For unequal sizes, SecondSize
// is the larger size and Witness binds Derived at Size to Second at SecondSize.
// FirstID and SecondID identify the signed statements where available.
type HeadConflict struct {
	Size              uint64
	First, Second     merkle.Hash
	SecondSize        uint64
	Derived           merkle.Hash
	Witness           string
	FirstID, SecondID [32]byte
}
